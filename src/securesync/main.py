"""Entry point for the SecureSync application."""

import asyncio
import contextlib
import signal
import socket
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

import structlog

from securesync.application.observers.auto_sync_observer import AutoSyncFileObserver
from securesync.application.orchestration import SyncOrchestrator
from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.conflict_resolution import DetectConflictUseCase
from securesync.application.use_cases.delete_propagation import (
    PropagateDeletionUseCase,
    RemoteDeleteApplier,
)
from securesync.application.use_cases.discover_peers import DiscoverPeersUseCase
from securesync.application.use_cases.monitor_directories import MonitorDirectoriesUseCase
from securesync.application.use_cases.receive_pushed_files import ReceivePushedFilesUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.tombstone_reconciliation import ReconcileTombstonesUseCase
from securesync.application.use_cases.transfer_chunks import (
    DownloadChunksUseCase,
    UploadChunksUseCase,
)
from securesync.domain.chunk import ChunkCollection
from securesync.domain.conflict import VersionVector
from securesync.domain.manifest_exchange import PartialInventory
from securesync.domain.sync_direction import SyncDirectionResolver
from securesync.domain.transfer import TransferTransport
from securesync.infrastructure.chunking import build_chunking_strategy
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.partial_transfer_registry import PartialTransferRegistry
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    StreamingChunkReader,
)
from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader
from securesync.infrastructure.crypto.ed25519_identity_provider import Ed25519IdentityProvider
from securesync.infrastructure.crypto.pyca_crypto import (
    AesGcmCipher,
    PycaKeyExchangeProvider,
)
from securesync.infrastructure.filesystem.watchdog_watcher import WatchdogFileWatcher
from securesync.infrastructure.metadata.sqlite_metadata_repository import (
    SqliteMetadataRepository,
    SqliteTombstoneAckRepository,
)
from securesync.infrastructure.networking.announced_layout_store import InMemoryAnnouncedLayoutStore
from securesync.infrastructure.networking.file_trusted_peer_repository import (
    FileTrustedPeerRepository,
)
from securesync.infrastructure.networking.in_memory_conflict_repository import (
    InMemoryConflictRepository,
)
from securesync.infrastructure.networking.in_memory_peer_repository import InMemoryPeerRepository
from securesync.infrastructure.networking.mdns_discovery import MdnsDiscoveryService
from securesync.infrastructure.networking.rate_limited_transport import (
    RateLimitedTransferTransport,
)
from securesync.infrastructure.networking.session_store import PeerSession, SessionStore
from securesync.infrastructure.networking.tcp_manifest_exchange import (
    TcpManifestExchangeTransport,
)
from securesync.infrastructure.networking.tcp_transport import TcpTransferTransport
from securesync.infrastructure.networking.x25519_handshake import HandshakeServer, X25519Handshake
from securesync.infrastructure.networking.x25519_session_coordinator import (
    X25519SessionCoordinator,
)
from securesync.shared.rate_limit import TokenBucketRateLimiter

logger = structlog.get_logger()

#: Interface to listen on for the handshake server and transfer transport.
_LISTEN_HOST = "0.0.0.0"  # noqa: S104 — SecureSync is meant to accept LAN peer connections


async def _drain_inbound_handshakes(
    handshake_server: HandshakeServer, sessions: SessionStore
) -> None:
    """Feed completed inbound (responder-side) handshakes into the shared session store.

    `X25519SessionCoordinator` only records sessions for handshakes
    *this* device initiates — this loop is the equivalent for
    handshakes other peers initiate against this device's
    `HandshakeServer`.

    A responder-side session is recorded **unconfirmed**: it becomes usable
    once the first inbound frame authenticates under it, which proves the peer
    actually holds the derived keys. Recording it (rather than replacing any
    existing session) is what lets a restarted peer reconnect without evicting
    a healthy session.
    """
    while True:
        result = await handshake_server.results.get()
        sessions.put(
            PeerSession(
                peer_id=result.peer_device_id,
                session_id=result.session_id,
                role=result.role,
                send_key=result.send_key,
                receive_key=result.receive_key,
                transfer_port=result.peer_transfer_port,
                manifest_port=result.peer_manifest_port,
                confirmed=False,
            )
        )


async def bootstrap(
    config_path: str, *, on_ready: Callable[[SyncOrchestrator], None] | None = None
) -> None:
    """Initialize and start the application.

    Args:
        config_path: Path to the YAML configuration file.
        on_ready: Optional hook called with the fully-wired
            `SyncOrchestrator` right after construction, before
            `start()`/`wait_until_stopped()` block this coroutine.
            Exists so tests can grab a fully-wired orchestrator
            without needing a real mDNS network. Must not block.
    """
    logger.info("application_bootstrap_started", config_path=config_path)

    # 1. Load configuration.
    config = YamlConfigLoader.load_for_sync(config_path)
    hostname = socket.gethostname()

    # 2. Wire dependencies — every adapter here is a real implementation.
    #
    # Every successfully-started service is pushed onto `stop_stack`
    # immediately after its start returns, and the `finally` below
    # unwinds the stack in reverse. This matters because cancellation
    # (Ctrl+C, SIGTERM) does not politely wait for startup to finish:
    # on a slow runner a cancel can land while services are still being
    # brought up, and without the stack the half-wired daemon would
    # leave ports bound and databases open. (Found on CI: a Windows
    # runner cancelled bootstrap mid-setup and the test's identity file
    # never appeared.)
    stop_stack: list[Callable[[], Awaitable[None]]] = []
    drain_task: asyncio.Task[None] | None = None
    receive_pushes_task: asyncio.Task[None] | None = None

    metadata_repo = SqliteMetadataRepository(config.storage.database_path)
    await metadata_repo.connect()
    stop_stack.append(metadata_repo.close)

    # ADR-0030: the per-peer "holds no copy" acknowledgements that the
    # tombstone reconciliation pass consumes. Same database file as the
    # metadata store — the two answer one question together.
    tombstone_acks = SqliteTombstoneAckRepository(config.storage.database_path)
    await tombstone_acks.connect()
    stop_stack.append(tombstone_acks.close)
    # One-off resolve() during startup bootstrap, not a hot loop — the
    # anyio/trio Path this rule wants isn't worth a new dependency here.
    storage_dir = Path(config.storage.database_path).resolve().parent  # noqa: ASYNC240

    identity_provider = Ed25519IdentityProvider(storage_dir)
    own_identity = identity_provider.load_or_create()
    device_id = config.device_id or own_identity.default_device_id
    # Real fingerprint now: the identity's own public key, not a
    # display-only hash of the device_id.
    fingerprint = own_identity.public_key.hex()[:16]

    discovery_service = MdnsDiscoveryService(
        device_id=device_id,
        hostname=hostname,
        fingerprint=fingerprint,
        port=config.network.port,
    )
    peer_repository = InMemoryPeerRepository()
    discovery_use_case = DiscoverPeersUseCase(discovery_service, peer_repository)

    conflict_repository = InMemoryConflictRepository()
    conflict_use_case = DetectConflictUseCase(conflict_repository)

    # 3. Wire the real, authenticated, multi-peer transfer path.
    key_exchange = PycaKeyExchangeProvider()
    trusted_peers = FileTrustedPeerRepository(storage_dir / "trusted_peers.json")
    sessions = SessionStore()

    handshake = X25519Handshake(
        device_id,
        config.network.transfer_port,
        config.network.manifest_port,
        key_exchange,
        identity_provider,
        own_identity,
        trusted_peers,
    )
    handshake_server = HandshakeServer(handshake)
    await handshake_server.start(_LISTEN_HOST, config.network.port)
    stop_stack.append(handshake_server.stop)
    drain_task = asyncio.create_task(_drain_inbound_handshakes(handshake_server, sessions))

    session_coordinator = X25519SessionCoordinator(handshake, sessions)
    cipher = AesGcmCipher()
    tcp_transport = TcpTransferTransport(
        device_id, _LISTEN_HOST, config.network.transfer_port, cipher, sessions
    )
    await tcp_transport.start()

    # ADR-0031: a configured bandwidth limit wraps the started TCP
    # transport at the port seam — pushes and pulls are paced, the TCP
    # adapter stays byte-plumbing. `bandwidth_limit_mib_s: 0` (the
    # default) skips the wrapper entirely, so the hot path is untouched
    # unless the user asked to be throttled.
    transport: TransferTransport = tcp_transport
    if config.network.bandwidth_limit_mib_s > 0:
        rate = config.network.bandwidth_limit_mib_s * 1024 * 1024
        # The burst is two chunk sizes, so a send after an idle period
        # never waits for tokens it has already banked.
        burst = 2 * config.storage.chunk_size
        transport = RateLimitedTransferTransport(
            tcp_transport,
            TokenBucketRateLimiter(rate, burst),
            TokenBucketRateLimiter(rate, burst),
        )
        logger.info(
            "bandwidth_limit_enabled",
            mib_per_second=config.network.bandwidth_limit_mib_s,
            burst_bytes=burst,
        )
    # The wrapper's stop delegates to the inner transport, so the TCP
    # transport's own stop is the one entry the shutdown stack needs.
    stop_stack.append(tcp_transport.stop)

    download_use_case = DownloadChunksUseCase(transport)
    upload_use_case = UploadChunksUseCase(transport)

    # See ADR-0025/0026: `push` (unlike `pull`) has no request/response
    # round trip, so a background loop has to actively drain arriving
    # chunks and reconstruct each file itself, rather than waiting for
    # something to ask for them by hash the way `request_chunks` does.
    # The local chunk manifests peers request are the same store
    # ComputeDeltaUseCase already reads baselines from (ADR-0010: this
    # repository already is SecureSync's persistent manifest store).
    chunking_strategy = build_chunking_strategy(
        config.storage.chunking_strategy,
        chunk_size=config.storage.chunk_size,
        cdc_avg_chunk_size=config.storage.cdc_avg_chunk_size,
    )
    chunk_repository = FileChunkRepository(storage_dir=Path(config.storage.chunk_repository_path))

    # The file-sync pipeline (manifest exchange + delta + transfer +
    # version-aware direction). Without it, auto-push-on-discovery
    # (ADR-0023/0024) is a silent no-op: `_auto_push_known_files`
    # returns immediately whenever `sync_file_use_case` is `None`.
    #
    # `recently_received` is shared by the receive path, the pull
    # direction, and the watcher wired below: writes a peer caused must
    # not be re-synced by the watcher as if the user had made them —
    # that echo-bump is exactly what turns the sender's next real edit
    # into a bogus conflict (see received_file_registry's docstring).
    recently_received = RecentlyReceivedFiles()

    # ADR-0034: layouts peers announce before pushing, so a delta push
    # whose omitted chunks sit at shifted offsets can still be
    # assembled exactly. Transient, bounded, memory-only state — the
    # receiver needs a layout only while its push is in flight.
    announced_layouts = InMemoryAnnouncedLayoutStore()

    # ADR-0032: persistence for parked partial transfers. `resume_
    # retention_days: 0` opts out entirely — no registry is built, the
    # receiver keeps the exact pre-1.9 discard-on-interrupt behaviour.
    partial_registry = None
    if config.storage.resume_retention_days > 0:
        partial_registry = PartialTransferRegistry(
            storage_dir / "partial_transfers.json",
            retention_days=config.storage.resume_retention_days,
        )

    async def _build_manifest_from_disk(path: Path) -> ChunkCollection:
        """Rebuild a completed file's manifest from its bytes on disk.

        The receive path records this as the baseline, so the next push
        to this device is a real delta against what it actually holds.
        """
        return await CalculateChunkHashesUseCase(
            StreamingChunkReader(), SHA256HashProvider()
        ).build_manifest(path, chunking_strategy, chunk_size=config.storage.chunk_size)

    receive_pushed_files_use_case = ReceivePushedFilesUseCase(
        transport,
        Path(config.storage.sync_directory),
        LocalFileReconstructor(),
        metadata_repo,
        device_id,
        # Verifies every arriving chunk against the digest the sender
        # declared before a single byte is written (ADR-0027).
        SHA256HashProvider(),
        chunk_repository=chunk_repository,
        manifest_builder=_build_manifest_from_disk,
        received_files=recently_received,
        partial_registry=partial_registry,
        announced_layouts=announced_layouts,
    )
    receive_pushes_task = asyncio.create_task(receive_pushed_files_use_case.run_forever())

    # The receiving side of delete propagation (ADR-0028): the policy
    # that decides whether a peer's delete notification applies here.
    # It is a plain callable so the TCP transport can take it without
    # importing the application layer.
    remote_delete_applier = RemoteDeleteApplier(
        metadata_repo,
        chunk_repository,
        Path(config.storage.sync_directory),
        device_id,
        received_files=recently_received,
        ack_store=tombstone_acks,
    )

    def _partial_inventory(relative_path: str) -> PartialInventory | None:
        """Report this device's parked partial for a file (ADR-0032).

        The manifest exchange asks this on every manifest request, so a
        peer whose push was interrupted learns which chunk indices are
        already here and re-sends only the missing ones.
        """
        if partial_registry is None:
            return None
        parked = partial_registry.get(relative_path)
        if parked is None:
            return None
        return PartialInventory(fingerprint=parked.fingerprint, indices=frozenset(parked.indices))

    manifest_exchange = TcpManifestExchangeTransport(
        device_id,
        _LISTEN_HOST,
        config.network.manifest_port,
        cipher,
        sessions,
        chunk_repository,
        Path(config.storage.sync_directory),
        metadata_lookup=metadata_repo,
        delete_handler=remote_delete_applier.handle_delete,
        compression_enabled=config.network.compression_enabled,
        partial_inventory_provider=_partial_inventory,
        announced_layouts=announced_layouts,
    )
    await manifest_exchange.start()
    stop_stack.append(manifest_exchange.stop)

    # The file-sync pipeline (manifest exchange + delta + transfer +
    # version-aware direction). Without it, auto-push-on-discovery
    # (ADR-0023/0024) is a silent no-op: `_auto_push_known_files`
    # returns immediately whenever `sync_file_use_case` is `None`.
    async def _local_version(relative_path: str) -> VersionVector | None:
        """Look up this device's own recorded version for a file.

        Lets `SyncFileUseCase.push` include a real version vector with
        each push (see ADR-0026) instead of leaving the receiving
        side's `ReceivePushedFilesUseCase` to fall back to inventing
        one from scratch.
        """
        existing = await metadata_repo.get_file_metadata(relative_path)
        return existing.version_vector if existing is not None else None

    sync_file_use_case = SyncFileUseCase(
        manifest_exchange=manifest_exchange,
        chunk_file_use_case=ChunkFileUseCase(StreamingChunkReader(), SHA256HashProvider()),
        calculate_hashes_use_case=CalculateChunkHashesUseCase(
            StreamingChunkReader(), SHA256HashProvider()
        ),
        upload_use_case=upload_use_case,
        chunk_repository=chunk_repository,
        file_reconstructor=LocalFileReconstructor(),
        hasher=SHA256HashProvider(),
        local_version_provider=_local_version,
        direction_resolver=SyncDirectionResolver(),
        received_files=recently_received,
    )

    orchestrator = SyncOrchestrator(
        metadata_repo=metadata_repo,
        discovery_use_case=discovery_use_case,
        conflict_use_case=conflict_use_case,
        download_use_case=download_use_case,
        upload_use_case=upload_use_case,
        session_coordinator=session_coordinator,
        sync_file_use_case=sync_file_use_case,
        sync_root=Path(config.storage.sync_directory),
        chunking_strategy=chunking_strategy,
        chunk_size=config.storage.chunk_size,
        discovery_enabled=config.network.discovery_enabled,
        device_id=device_id,
        chunk_repository=chunk_repository,
        delete_propagator=PropagateDeletionUseCase(manifest_exchange, device_id, tombstone_acks),
        tombstone_acks=tombstone_acks,
    )

    # ADR-0030: periodically prune tombstones every peer (and this
    # device) has acknowledged, once the youngest acknowledgement is
    # older than the retention window. The cancellation in the finally
    # below is the stop signal, like every background loop here.
    tombstone_task: asyncio.Task[None] | None = None
    if config.storage.tombstone_reconcile_interval_s > 0:
        tombstone_reconciler = ReconcileTombstonesUseCase(
            metadata_repo,
            peer_repository,
            tombstone_acks,
            device_id,
            retention_days=config.storage.tombstone_retention_days,
        )
        tombstone_task = asyncio.create_task(
            tombstone_reconciler.run_forever(config.storage.tombstone_reconcile_interval_s)
        )
    else:
        logger.info(
            "tombstone_reconciliation_disabled",
            note="tombstones are kept forever (1.8 behaviour)",
        )

    # 3b. Watch the sync directory: a created or modified file is synced
    # to every online peer the moment it settles (ADR-0006 finally meets
    # ADR-0023). The same fixed-size strategy and chunk size are used so
    # the manifests a watch-push builds are comparable with the ones
    # explicit sync and peer discovery produce. Deletions become
    # tombstones and propagate to peers (ADR-0028).
    sync_root = Path(config.storage.sync_directory)
    # One-off startup call, not a hot loop — the anyio/trio Path this
    # rule wants isn't worth a new dependency here (same reasoning as
    # the resolve() calls at the top of this function).
    sync_root.mkdir(parents=True, exist_ok=True)  # noqa: ASYNC240
    monitoring: MonitorDirectoriesUseCase | None = None
    if config.storage.watch_enabled:
        auto_sync_observer = AutoSyncFileObserver(
            orchestrator, sync_root, received_files=recently_received
        )
        monitoring = MonitorDirectoriesUseCase(WatchdogFileWatcher([sync_root]))
        monitoring.register_observer(auto_sync_observer)
        await monitoring.start()
        stop_stack.append(monitoring.stop)
    else:
        logger.info("filesystem_watch_disabled")

    if on_ready is not None:
        on_ready(orchestrator)

    # 4. Handle signals.
    #
    # asyncio's loop.add_signal_handler() isn't implemented on Windows
    # (see https://docs.python.org/3/library/asyncio-platforms.html) —
    # it raises NotImplementedError immediately, which used to crash
    # bootstrap() at this exact line on every Windows run. Fall back to
    # signal.signal() there: it can't interrupt the loop mid-await the
    # way add_signal_handler can, but a Ctrl+C still raises
    # KeyboardInterrupt into asyncio.run() on Windows, which
    # presentation/cli.py's `daemon` command already catches — so
    # graceful shutdown still works, it just takes the KeyboardInterrupt
    # path there instead of orchestrator.stop() here.
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.create_task(orchestrator.stop()))
        except NotImplementedError:
            logger.warning(
                "signal_handler_unsupported",
                signal=sig.name,
                note="platform doesn't support loop.add_signal_handler (e.g. Windows); "
                "relying on KeyboardInterrupt for graceful shutdown instead",
            )

    # 5. Start the orchestrator and run until stopped.
    try:
        await orchestrator.start()
        await orchestrator.wait_until_stopped()
    finally:
        # Unwind everything that started, newest first — including when
        # a cancellation lands mid-startup (see the stop_stack comment
        # at the top of the wiring section).
        for stop in reversed(stop_stack):
            with contextlib.suppress(Exception):
                await stop()
        for task in (drain_task, receive_pushes_task, tombstone_task):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        logger.info("application_shutdown_complete")


if __name__ == "__main__":
    config_file = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(bootstrap(config_file))
