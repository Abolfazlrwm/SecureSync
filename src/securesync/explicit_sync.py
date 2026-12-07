"""One-shot, CLI-driven sync against a peer the user names by address.

The daemon (``main.bootstrap``) runs continuously: it discovers peers
over mDNS, reacts to each discovery with an automatic push (ADR-0023),
and stays listening so other peers can reach it. ``securesync sync`` and
``securesync pull`` are the explicit counterpart: the user names the
files and the peer, and this module wires just enough of the stack to do
the job and exit — no discovery, nothing left running.

No local port is bound, because a push or a pull only connects out: the
handshake opens the session, the manifest exchange asks the peer what it
has, and chunks move over short-lived client connections to the peer's
advertised ports. The listeners inside ``bootstrap`` exist for the
reverse direction — a peer pushing to *us* — which a one-shot sync never
needs. As a side effect, an explicit sync can run beside a local daemon
without fighting it over ports.

Trust works exactly as it does in the daemon: the handshake is
trust-on-first-use (ADR-0019), so the first sync with a new peer pins its
Ed25519 identity into the same ``trusted_peers.json`` the daemon reads;
every sync after that fails if the pinned key stops matching.

Files are recorded in the same metadata store the daemon uses, with this
device's own counter bumped per push, so the receiving side gets a real
version vector rather than having to invent one (ADR-0026). Files pulled
from a peer record the version vector the peer reported, which is what
keeps a later conflict resolution honest.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import structlog

from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import UploadChunksUseCase
from securesync.domain.chunking import ChunkingStrategy
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.domain.sync_direction import SyncDirectionResolver
from securesync.infrastructure.chunking import build_chunking_strategy
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    StreamingChunkReader,
)
from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader
from securesync.infrastructure.crypto.ed25519_identity_provider import Ed25519IdentityProvider
from securesync.infrastructure.crypto.pyca_crypto import AesGcmCipher, PycaKeyExchangeProvider
from securesync.infrastructure.metadata.sqlite_metadata_repository import SqliteMetadataRepository
from securesync.infrastructure.networking.file_trusted_peer_repository import (
    FileTrustedPeerRepository,
)
from securesync.infrastructure.networking.rate_limited_transport import configure_transfer
from securesync.infrastructure.networking.session_store import SessionStore
from securesync.infrastructure.networking.tcp_manifest_exchange import (
    TcpManifestExchangeTransport,
)
from securesync.infrastructure.networking.tcp_transport import TcpTransferTransport
from securesync.infrastructure.networking.x25519_handshake import X25519Handshake
from securesync.infrastructure.networking.x25519_session_coordinator import (
    X25519SessionCoordinator,
)

logger = structlog.get_logger(__name__)


class ExplicitSyncError(Exception):
    """A one-shot sync could not run at all (config, peer unreachable)."""


@dataclass(frozen=True, slots=True)
class FileSyncOutcome:
    """What happened to one file the user asked to sync."""

    relative_path: str
    direction: str
    transferred_count: int = 0
    error: str | None = None


async def sync_paths(
    config_path: str,
    paths: list[str],
    peer_host: str,
    peer_port: int,
    *,
    direction: Literal["push", "pull"],
) -> list[FileSyncOutcome]:
    """Push or pull named files with one peer, then return.

    Args:
        config_path: Path to this device's YAML config (same file the
            daemon reads).
        paths: Files to sync. Given relative to the working directory
            or absolute, but every one of them must live inside this
            device's configured sync directory — the relative path to
            the sync root is the identifier both sides share (ADR-0022).
        peer_host: The peer's handshake host.
        peer_port: The peer's handshake port (its config's
            ``network.port``).
        direction: ``push`` sends this device's copy; ``pull`` fetches
            the peer's.

    Returns:
        One outcome per requested file, in order.

    Raises:
        ExplicitSyncError: The config is unusable, a path escapes the
            sync root or doesn't exist, or the peer couldn't be
            reached for a handshake.
    """
    try:
        config = YamlConfigLoader.load_for_sync(config_path)
    except (OSError, ValueError, TypeError) as exc:
        raise ExplicitSyncError(f"Invalid sync configuration: {exc}") from exc
    storage_dir = Path(config.storage.database_path).resolve().parent  # noqa: ASYNC240
    sync_root = Path(config.storage.sync_directory).resolve()  # noqa: ASYNC240

    relative_paths = [
        _resolve_under_root(raw, sync_root, must_exist=(direction == "push")) for raw in paths
    ]

    metadata_repo = SqliteMetadataRepository(config.storage.database_path)
    await metadata_repo.connect()
    try:
        identity_provider = Ed25519IdentityProvider(storage_dir)
        own_identity = identity_provider.load_or_create()
        device_id = config.device_id or own_identity.default_device_id

        sessions = SessionStore()
        handshake = X25519Handshake(
            device_id,
            config.network.transfer_port,
            config.network.manifest_port,
            PycaKeyExchangeProvider(),
            identity_provider,
            own_identity,
            FileTrustedPeerRepository(storage_dir / "trusted_peers.json"),
        )
        coordinator = X25519SessionCoordinator(handshake, sessions)

        try:
            peer_device_id = await coordinator.connect_to_address(peer_host, peer_port)
        except OSError as e:
            raise ExplicitSyncError(
                f"could not reach a SecureSync peer at {peer_host}:{peer_port} "
                f"({e}); is its daemon running?"
            ) from e

        peer = Peer(
            identity=PeerIdentity(
                device_id=peer_device_id,
                hostname=peer_host,
                fingerprint="n/a",
            ),
            address=PeerAddress(ip_address=peer_host, port=peer_port),
            capabilities=PeerCapabilities(version="1.0"),
        )

        cipher = AesGcmCipher()
        # Client-only transports: never started, so nothing listens and
        # nothing conflicts with a local daemon's own ports.
        tcp_transport = TcpTransferTransport(
            device_id, "127.0.0.1", config.network.transfer_port, cipher, sessions
        )
        transport, download_limiter = configure_transfer(tcp_transport, config)
        chunk_repository = FileChunkRepository(
            storage_dir=Path(config.storage.chunk_repository_path)
        )
        manifest_exchange = TcpManifestExchangeTransport(
            device_id,
            "127.0.0.1",
            config.network.manifest_port,
            cipher,
            sessions,
            chunk_repository,
            sync_root,
            metadata_lookup=metadata_repo,
            compression_enabled=config.network.compression_enabled,
        )

        async def _local_version(relative_path: str) -> VersionVector | None:
            existing = await metadata_repo.get_file_metadata(relative_path)
            return existing.version_vector if existing is not None else None

        sync_file_use_case = SyncFileUseCase(
            manifest_exchange=manifest_exchange,
            chunk_file_use_case=ChunkFileUseCase(StreamingChunkReader(), SHA256HashProvider()),
            calculate_hashes_use_case=CalculateChunkHashesUseCase(
                StreamingChunkReader(), SHA256HashProvider()
            ),
            upload_use_case=UploadChunksUseCase(transport),
            chunk_repository=chunk_repository,
            file_reconstructor=LocalFileReconstructor(),
            hasher=SHA256HashProvider(),
            local_version_provider=_local_version,
            download_limiter=download_limiter,
            direction_resolver=SyncDirectionResolver(),
        )
        strategy = build_chunking_strategy(
            config.storage.chunking_strategy,
            chunk_size=config.storage.chunk_size,
            cdc_avg_chunk_size=config.storage.cdc_avg_chunk_size,
        )

        outcomes: list[FileSyncOutcome] = []
        for relative_path in relative_paths:
            outcome = await _sync_one(
                direction,
                sync_file_use_case,
                metadata_repo,
                peer,
                sync_root,
                relative_path,
                strategy,
                chunk_size=config.storage.chunk_size,
                device_id=device_id,
            )
            outcomes.append(outcome)
        return outcomes
    finally:
        await metadata_repo.close()


async def _sync_one(
    direction: Literal["push", "pull"],
    sync_file_use_case: SyncFileUseCase,
    metadata_repo: SqliteMetadataRepository,
    peer: Peer,
    sync_root: Path,
    relative_path: str,
    strategy: ChunkingStrategy,
    *,
    chunk_size: int,
    device_id: str,
) -> FileSyncOutcome:
    """Run one file in the requested direction, updating the local metadata store."""
    try:
        if direction == "push":
            await _bump_local_version(metadata_repo, device_id, relative_path)
            result = await sync_file_use_case.push(
                peer, sync_root, relative_path, strategy, chunk_size=chunk_size
            )
        else:
            result = await sync_file_use_case.pull(
                peer, sync_root, relative_path, strategy, chunk_size=chunk_size
            )
            if not result.remote_found:
                raise ExplicitSyncError(f"Peer has no committed manifest for {relative_path!r}")
            # Record the version paired with the bytes we actually verified,
            # including a zero-chunk transfer. A later lookup can race an edit.
            if result.source_version is not None:
                await metadata_repo.save_file_metadata(
                    FileMetadata(
                        file_path=relative_path,
                        version_vector=result.source_version,
                        last_modified=datetime.now(UTC),
                    )
                )
        return FileSyncOutcome(
            relative_path=relative_path,
            direction=direction,
            transferred_count=result.transferred_count,
        )
    except Exception as e:  # noqa: BLE001 — one bad file must not kill the batch
        logger.warning("explicit_sync_file_failed", relative_path=relative_path, error=str(e))
        return FileSyncOutcome(relative_path=relative_path, direction=direction, error=str(e))


async def _bump_local_version(
    metadata_repo: SqliteMetadataRepository, device_id: str, relative_path: str
) -> None:
    """Record this device's next version for `relative_path` before pushing."""
    existing = await metadata_repo.get_file_metadata(relative_path)
    counters = dict(existing.version_vector.counters) if existing is not None else {}
    counters[device_id] = counters.get(device_id, 0) + 1
    await metadata_repo.save_file_metadata(
        FileMetadata(
            file_path=relative_path,
            version_vector=VersionVector(counters),
            last_modified=datetime.now(UTC),
        )
    )


def _resolve_under_root(raw: str, sync_root: Path, *, must_exist: bool) -> str:
    """Turn a user-supplied path into a sync-root-relative one, safely.

    A relative path resolves against the working directory when it
    exists there, and against the sync directory otherwise, so
    `securesync sync report.md` works from anywhere as long as the file
    lives in the sync root. Push requires an existing file; pull does
    not — the whole point of a pull is often that the local copy is
    missing.

    Raises:
        ExplicitSyncError: The path escapes the sync root, or for push
            doesn't exist or isn't a plain file.
    """
    given = Path(raw).expanduser()
    if given.is_absolute():
        absolute = given.resolve()  # noqa: ASYNC240
    elif (Path.cwd() / given).exists():
        absolute = (Path.cwd() / given).resolve()  # noqa: ASYNC240
    else:
        absolute = (sync_root / given).resolve()  # noqa: ASYNC240
    try:
        relative = absolute.relative_to(sync_root)
    except ValueError as e:
        raise ExplicitSyncError(
            f"{raw} is outside this device's sync directory ({sync_root}); "
            "explicit sync only moves files that live there"
        ) from e
    if must_exist and not absolute.is_file():
        raise ExplicitSyncError(f"{raw} is not an existing file")
    return relative.as_posix()


def run_sync(
    config_path: str,
    paths: list[str],
    peer_host: str,
    peer_port: int,
    *,
    direction: Literal["push", "pull"],
) -> list[FileSyncOutcome]:
    """Blocking entry point the CLI commands call."""
    return asyncio.run(sync_paths(config_path, paths, peer_host, peer_port, direction=direction))
