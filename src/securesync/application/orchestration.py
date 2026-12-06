"""Orchestration layer coordinating all synchronization components."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum, unique
from pathlib import Path
from typing import Protocol

import structlog

from securesync.application.use_cases.conflict_resolution import DetectConflictUseCase
from securesync.application.use_cases.discover_peers import DiscoverPeersUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import (
    DownloadChunksUseCase,
    UploadChunksUseCase,
)
from securesync.domain.chunking import ChunkingStrategy, ChunkRepository
from securesync.domain.conflict import VersionVector
from securesync.domain.handshake import SessionCoordinator
from securesync.domain.metadata import FileMetadata, MetadataRepository, TombstoneAckRepository
from securesync.domain.networking import Peer

logger = structlog.get_logger()

#: How often (seconds) the sync loop polls for newly online peers.
_POLL_INTERVAL_SECONDS = 5


@unique
class SyncState(StrEnum):
    """Possible states of the synchronization engine."""

    IDLE = "idle"
    SCANNING = "scanning"
    SYNCING = "syncing"
    PAUSED = "paused"
    ERROR = "error"


@dataclass
class SyncStats:
    """Aggregated metrics for the current synchronization session."""

    files_processed: int = 0
    bytes_transferred: int = 0
    conflicts_detected: int = 0
    errors_encountered: int = 0


class DeletePropagator(Protocol):
    """Notifies peers that a locally deleted file is gone (ADR-0028).

    A structural type (:class:`~typing.Protocol`), like the other
    collaborator seams here: the real implementation is
    :class:`~securesync.application.use_cases.delete_propagation.
    PropagateDeletionUseCase`; tests supply a fake.
    """

    async def propagate(
        self, relative_path: str, tombstone_vector: VersionVector, peers: list[Peer]
    ) -> int:
        """Notify ``peers`` of the deletion; return how many applied it."""
        ...


class SyncOrchestrator:
    """The central coordinator for SecureSync's operations.

    This class wires together discovery, transfer, metadata, and
    conflict resolution into a cohesive synchronization service.
    ``download_use_case``/``upload_use_case`` are optional: a real
    peer-to-peer chunk transport
    (:class:`~securesync.infrastructure.networking.in_process_transport.InProcessTransferTransport`
    for same-process peer pairs today; a socket-based adapter is
    future work — see ``docs/adr/0016-in-process-encrypted-transport.md``)
    can be supplied once available; without one, the orchestrator still
    discovers peers and tracks local file metadata, it just can't move
    chunk bytes yet.
    """

    def __init__(
        self,
        metadata_repo: MetadataRepository,
        discovery_use_case: DiscoverPeersUseCase,
        conflict_use_case: DetectConflictUseCase,
        download_use_case: DownloadChunksUseCase | None = None,
        upload_use_case: UploadChunksUseCase | None = None,
        session_coordinator: SessionCoordinator | None = None,
        sync_file_use_case: SyncFileUseCase | None = None,
        sync_root: Path | None = None,
        chunking_strategy: ChunkingStrategy | None = None,
        chunk_size: int | None = None,
        discovery_enabled: bool = True,
        device_id: str | None = None,
        chunk_repository: ChunkRepository | None = None,
        delete_propagator: DeletePropagator | None = None,
        tombstone_acks: TombstoneAckRepository | None = None,
    ) -> None:
        """Initialize the orchestrator.

        Args:
            metadata_repo: Store for locally known file metadata.
            discovery_use_case: Discovers and tracks peers on the network.
            conflict_use_case: Detects version conflicts between local
                and remote file metadata.
            download_use_case: Downloads chunks from a peer, if a real
                transport is available.
            upload_use_case: Uploads chunks to a peer, if a real
                transport is available.
            session_coordinator: Establishes an encrypted, authenticated
                session with a newly discovered peer (see
                ``docs/adr/0020-multi-peer-session-keys-and-main-py-wiring.md``).
                Without one, peers are tracked but chunk transfer has
                no negotiated keys to use even if `download_use_case`/
                `upload_use_case` are set.
            sync_file_use_case: Pushes locally known files to a newly
                discovered peer (see ``docs/adr/0023-automatic-push-on-peer-discovery.md``).
                Without one, peer discovery still happens but nothing
                is synced automatically.
            sync_root: This device's local sync directory, required
                when `sync_file_use_case` is set.
            chunking_strategy: Decides chunk boundaries for files being
                pushed, required when `sync_file_use_case` is set.
            chunk_size: Recorded on manifests built for pushed files,
                required when `sync_file_use_case` is set.
            discovery_enabled: Whether to run peer discovery at all.
                Mirrors ``network.discovery_enabled`` in the config. With
                it off, the daemon still serves explicit ``sync --peer``
                pushes over its TCP listeners, but never touches mDNS —
                what you want on hosts without multicast (containers,
                CI sandboxes), where zeroconf registration can block and
                take the whole daemon down with it.
            device_id: This device's own identity, recorded in version
                vectors when a watched file is synced (see
                :meth:`sync_path_to_online_peers`). Optional because
                version bumping only matters when pushes actually run.
            chunk_repository: The chunk-baseline store. When provided,
                :meth:`mark_file_deleted` also drops the deleted
                file's cached manifest, so this device stops serving
                content its own lineage says is gone (ADR-0028).
            delete_propagator: Notifies peers of deletions (ADR-0028).
                When ``None``, deletions stay local tombstones —
                peers keep their copies, the pre-propagation behavior.
        """
        self._metadata_repo = metadata_repo
        self._discovery_use_case = discovery_use_case
        self._discovery_enabled = discovery_enabled
        self._download_use_case = download_use_case
        self._upload_use_case = upload_use_case
        self._conflict_use_case = conflict_use_case
        self._session_coordinator = session_coordinator
        self._sync_file_use_case = sync_file_use_case
        self._sync_root = sync_root
        self._chunking_strategy = chunking_strategy
        self._chunk_size = chunk_size
        self._device_id = device_id
        self._chunk_repository = chunk_repository
        self._delete_propagator = delete_propagator
        self._tombstone_acks = tombstone_acks

        self._state = SyncState.IDLE
        self._stats = SyncStats()
        self._active_peers: set[str] = set()
        self._sync_task: asyncio.Task[None] | None = None
        self._stop_lock = asyncio.Lock()
        self._stop_event = asyncio.Event()

    @property
    def state(self) -> SyncState:
        """The orchestrator's current lifecycle state."""
        return self._state

    @property
    def stats(self) -> SyncStats:
        """A snapshot of the current session's aggregated metrics."""
        return self._stats

    @property
    def metadata_repo(self) -> MetadataRepository:
        """The metadata repository this orchestrator was built with.

        Exposed so a caller that already holds the orchestrator (e.g.
        `main.py`'s `on_ready` test hook) doesn't need to separately
        thread the same repository through as well.
        """
        return self._metadata_repo

    @property
    def discovery_use_case(self) -> DiscoverPeersUseCase:
        """The peer-discovery use case this orchestrator was built with.

        Exposed for the same reason as :attr:`metadata_repo` — the
        composition root (and integration tests standing in for mDNS,
        which needs real multicast) already holds the orchestrator and
        should not have to re-wire discovery separately to mark a peer
        as online, which is `DiscoverPeersUseCase.on_peer_discovered`'s
        job.
        """
        return self._discovery_use_case

    @property
    def download_use_case(self) -> DownloadChunksUseCase | None:
        """The configured `DownloadChunksUseCase`, or `None` if none was wired.

        Exposed for the same reason as `metadata_repo` — see there.
        Unsolicited inbound pushes are drained by
        `ReceivePushedFilesUseCase` in `main.py` instead.
        """
        return self._download_use_case

    async def start(self) -> None:
        """Start the synchronization engine (and discovery, if enabled)."""
        if self._state != SyncState.IDLE:
            return

        self._state = SyncState.SCANNING
        self._stop_event.clear()
        if self._discovery_enabled:
            await self._discovery_use_case.start()
        self._sync_task = asyncio.create_task(self._run_sync_loop())
        logger.info("orchestrator_started")

    def request_stop(self) -> None:
        """Wake the daemon's wait loop; teardown is owned by its resource stack."""
        self._stop_event.set()

    async def stop(self) -> None:
        """Stop discovery and drain the loop once, even with competing callers."""
        self.request_stop()
        async with self._stop_lock:
            if self._state == SyncState.IDLE:
                return
            if self._sync_task:
                await self._sync_task
            if self._discovery_enabled:
                await self._discovery_use_case.stop()
            self._state = SyncState.IDLE
            logger.info("orchestrator_stopped")

    async def wait_until_stopped(self) -> None:
        """Block until :meth:`stop` has been called and processed.

        Intended for a composition root's main loop — e.g.
        ``await orchestrator.wait_until_stopped()`` after
        :meth:`start` — so callers never need to reach into this
        class's internals to wait on its lifecycle.
        """
        await self._stop_event.wait()

    async def sync_path_to_online_peers(self, relative_path: str) -> int:
        """Sync one file with every currently-online peer, right now.

        This is the filesystem watcher's entry point (ADR-0006 meets
        ADR-0023): a create/modify event inside the sync directory
        lands here, and each online peer gets the file through the
        same version-aware ``SyncFileUseCase.sync`` that peer
        discovery uses — so the direction (push/pull/noop/conflict)
        is still decided by version vectors, not blindly overwritten.

        The local version vector is bumped first (when ``device_id``
        is known) so this device's edit is causally newer than its own
        previous state, exactly like ``explicit_sync`` does for CLI
        pushes. Without a known ``device_id`` the push still runs; it
        just can't claim a new local version.

        Args:
            relative_path: The changed file, relative to the sync root
                (the identifier both sides share — ADR-0022).

        Returns:
            How many chunks crossed the network in total. Zero when
            nothing was online or nothing needed transferring.
        """
        if self._sync_file_use_case is None:
            return 0

        if self._sync_root is None or self._chunking_strategy is None or self._chunk_size is None:
            logger.warning(
                "watch_sync_misconfigured",
                reason="sync_file_use_case requires sync_root, chunking_strategy, and chunk_size",
            )
            return 0

        await self._bump_local_version(relative_path)

        online_peers = await self._discovery_use_case.list_online_peers()
        if not online_peers:
            logger.debug("watch_sync_no_online_peers", relative_path=relative_path)
            return 0

        transferred_total = 0
        for peer in online_peers:
            if self._session_coordinator is not None:
                try:
                    await self._session_coordinator.ensure_session(peer)
                except Exception as e:
                    self._stats.errors_encountered += 1
                    logger.warning(
                        "session_establishment_failed", device_id=peer.device_id, error=str(e)
                    )
            try:
                result = await self._sync_file_use_case.sync(
                    peer,
                    self._sync_root,
                    relative_path,
                    self._chunking_strategy,
                    chunk_size=self._chunk_size,
                )
            except Exception as e:
                self._stats.errors_encountered += 1
                logger.warning(
                    "watch_sync_failed",
                    device_id=peer.device_id,
                    file_path=relative_path,
                    error=str(e),
                )
                continue

            transferred_total += result.transferred_count
            if result.transferred_count:
                logger.info(
                    "watch_sync_succeeded",
                    device_id=peer.device_id,
                    file_path=relative_path,
                    chunks_transferred=result.transferred_count,
                    direction=result.direction,
                )
        return transferred_total

    async def mark_file_deleted(self, relative_path: str) -> None:
        """Record a local deletion, stop serving it, and tell peers (ADR-0028).

        Three things happen, in order:

        1. The tombstone is written into the metadata store with the
           local counter bumped, which stops
           :meth:`_auto_push_known_files` from resurrecting the file
           and gives the deletion a causal claim to send. This device's
           own "holds no copy" acknowledgement is recorded alongside it
           (ADR-0030), so the tombstone can eventually be pruned once
           every peer has acknowledged too.
        2. The file's cached chunk manifest is discarded, so this
           device stops advertising content its own lineage says is
           gone — before the propagation step, so the window in which
           a peer could re-download the deleted file from the stale
           manifest is as short as the code allows.
        3. Every currently-online peer is notified through the
           `delete_propagator` (when one is wired). The receiver
           decides whether to apply; refusals and unreachable peers
           are logged, never raised. Peers that come online *later*
           learn about the deletion through
           :meth:`_auto_push_known_files`, which propagates
           tombstones alongside content.

        Args:
            relative_path: The deleted file, relative to the sync root.
        """
        existing = await self._metadata_repo.get_file_metadata(relative_path)
        counters = dict(existing.version_vector.counters) if existing is not None else {}
        if self._device_id is not None:
            counters[self._device_id] = counters.get(self._device_id, 0) + 1
        tombstone_vector = VersionVector(counters)
        await self._metadata_repo.save_file_metadata(
            FileMetadata(
                file_path=relative_path,
                version_vector=tombstone_vector,
                last_modified=datetime.now(UTC),
                is_deleted=True,
            )
        )
        logger.info("file_marked_deleted", file_path=relative_path)

        # ADR-0030: this device demonstrably holds no copy of the file
        # (the user deleted it; the tombstone is recorded; the chunk
        # baseline is dropped below). Record that, so the reconciliation
        # pass can one day prune this tombstone once every peer has
        # said the same. Bookkeeping, not correctness — never let it
        # break the deletion itself.
        if self._tombstone_acks is not None and self._device_id is not None:
            try:
                await self._tombstone_acks.record_ack(relative_path, self._device_id, "applied")
            except Exception as e:  # noqa: BLE001 — bookkeeping must not break the deletion
                logger.warning(
                    "tombstone_self_ack_record_failed",
                    relative_path=relative_path,
                    error=str(e),
                )

        if self._chunk_repository is not None and self._sync_root is not None:
            try:
                await asyncio.to_thread(
                    self._chunk_repository.discard, self._sync_root / relative_path
                )
            except Exception as e:  # noqa: BLE001 — a stale baseline must not break the deletion
                logger.warning(
                    "delete_cache_discard_failed", relative_path=relative_path, error=str(e)
                )

        if self._delete_propagator is None:
            return
        online_peers = await self._discovery_use_case.list_online_peers()
        if not online_peers:
            logger.debug("delete_propagation_no_online_peers", relative_path=relative_path)
            return
        applied = await self._delete_propagator.propagate(
            relative_path, tombstone_vector, online_peers
        )
        logger.info(
            "delete_propagation_finished",
            relative_path=relative_path,
            peers_notified=len(online_peers),
            peers_applied=applied,
        )

    async def _bump_local_version(self, relative_path: str) -> None:
        """Record this device's next version for ``relative_path``, if known.

        Skipped when ``device_id`` is unknown — a version vector keyed
        by nothing is worse than none (see ADR-0024's direction
        resolver, which treats an empty vector as "no local history").
        """
        if self._device_id is None:
            return
        existing = await self._metadata_repo.get_file_metadata(relative_path)
        counters = dict(existing.version_vector.counters) if existing is not None else {}
        counters[self._device_id] = counters.get(self._device_id, 0) + 1
        await self._metadata_repo.save_file_metadata(
            FileMetadata(
                file_path=relative_path,
                version_vector=VersionVector(counters),
                last_modified=datetime.now(UTC),
            )
        )

    async def pause(self) -> None:
        """Temporarily pause synchronization."""
        self._state = SyncState.PAUSED
        logger.info("orchestrator_paused")

    async def resume(self) -> None:
        """Resume a paused synchronization engine."""
        if self._state == SyncState.PAUSED:
            self._state = SyncState.SYNCING
            logger.info("orchestrator_resumed")

    async def _run_sync_loop(self) -> None:
        """Background loop that reacts to newly discovered peers.

        Polls :meth:`DiscoverPeersUseCase.list_online_peers` every
        :data:`_POLL_INTERVAL_SECONDS` seconds — peer discovery itself
        is push-based (:class:`~securesync.domain.networking.DiscoveryService`
        notifies :attr:`_discovery_use_case` the moment a peer appears),
        but bridging that into this loop's reaction is deliberately
        poll-based for simplicity, since a 5-second detection latency is
        immaterial for local-network peer sync.
        """
        try:
            while not self._stop_event.is_set():
                if self._state == SyncState.PAUSED:
                    await self._wait_or_timeout(1)
                    continue

                online_peers = await self._discovery_use_case.list_online_peers()
                new_peers = [
                    peer for peer in online_peers if peer.device_id not in self._active_peers
                ]
                for peer in new_peers:
                    await self.handle_peer_discovered(peer)

                await self._wait_or_timeout(_POLL_INTERVAL_SECONDS)

        except Exception as e:
            self._state = SyncState.ERROR
            self._stats.errors_encountered += 1
            logger.error("orchestrator_loop_failed", error=str(e))
        finally:
            self._state = SyncState.IDLE

    async def _wait_or_timeout(self, seconds: float) -> None:
        """Sleep for ``seconds``, returning immediately if stopped first.

        Using ``asyncio.wait_for`` on :attr:`_stop_event` instead of a
        plain ``asyncio.sleep`` means :meth:`stop` doesn't have to wait
        out an in-progress poll interval before the loop notices it
        should exit.
        """
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)

    async def handle_peer_discovered(self, peer: Peer) -> None:
        """React to a new peer being discovered.

        Marks the peer active, establishes an encrypted session with
        it (if a `session_coordinator` is configured), then — if a
        `sync_file_use_case` is configured — pushes every locally
        known, non-deleted file to `peer` (see
        ``docs/adr/0023-automatic-push-on-peer-discovery.md``).

        This is a one-way push, never a pull: real conflict
        resolution (deciding which side's version should win) is
        `_conflict_use_case`'s job and isn't wired into this path yet
        — see ``docs/adr/0020-multi-peer-session-keys-and-main-py-wiring.md``.
        `SyncFileUseCase.push` is idempotent on its own (it diffs
        against the peer's manifest and only sends chunks the peer
        is actually missing), so a peer that's already fully synced
        costs nothing here.

        Args:
            peer: The newly discovered, online peer.
        """
        self._active_peers.add(peer.device_id)
        logger.info("peer_added_to_sync", device_id=peer.device_id)

        if self._session_coordinator is not None:
            try:
                await self._session_coordinator.ensure_session(peer)
            except Exception as e:
                self._stats.errors_encountered += 1
                logger.warning(
                    "session_establishment_failed", device_id=peer.device_id, error=str(e)
                )

        local_files = await self._metadata_repo.list_all_files()
        self._stats.files_processed = len(local_files)

        if self._download_use_case is None or self._upload_use_case is None:
            logger.info(
                "chunk_transfer_not_available",
                device_id=peer.device_id,
                reason="no TransferTransport configured",
            )

        await self._auto_push_known_files(peer, local_files)

        if self._state == SyncState.SCANNING:
            self._state = SyncState.SYNCING

    async def _auto_push_known_files(self, peer: Peer, local_files: list[FileMetadata]) -> None:
        """Push each non-deleted file in `local_files` to `peer`, best-effort.

        Tombstoned files are not pushed (that would resurrect them) —
        instead their deletion is *propagated* to the peer (ADR-0028),
        so a device that comes online after the deletion happened
        learns about it too. One file failing (e.g. it was deleted
        from disk after `_metadata_repo` last recorded it) is logged
        and skipped rather than aborting the rest of the batch.
        """
        if self._sync_file_use_case is None:
            return

        if self._sync_root is None or self._chunking_strategy is None or self._chunk_size is None:
            logger.warning(
                "auto_push_misconfigured",
                device_id=peer.device_id,
                reason="sync_file_use_case requires sync_root, chunking_strategy, and chunk_size",
            )
            return

        tombstones = [f for f in local_files if f.is_deleted]
        if tombstones and self._delete_propagator is not None:
            for file_metadata in tombstones:
                try:
                    await self._delete_propagator.propagate(
                        file_metadata.file_path, file_metadata.version_vector, [peer]
                    )
                except Exception as e:  # noqa: BLE001 — one tombstone must not stop the batch
                    self._stats.errors_encountered += 1
                    logger.warning(
                        "tombstone_propagation_failed",
                        device_id=peer.device_id,
                        file_path=file_metadata.file_path,
                        error=str(e),
                    )

        for file_metadata in local_files:
            if file_metadata.is_deleted:
                continue

            try:
                result = await self._sync_file_use_case.sync(
                    peer,
                    self._sync_root,
                    file_metadata.file_path,
                    self._chunking_strategy,
                    chunk_size=self._chunk_size,
                )
            except Exception as e:
                self._stats.errors_encountered += 1
                logger.warning(
                    "auto_push_failed",
                    device_id=peer.device_id,
                    file_path=file_metadata.file_path,
                    error=str(e),
                )
                continue

            if result.transferred_count:
                logger.info(
                    "auto_push_succeeded",
                    device_id=peer.device_id,
                    file_path=file_metadata.file_path,
                    chunks_transferred=result.transferred_count,
                )
