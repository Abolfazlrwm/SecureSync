"""Orchestration layer coordinating all synchronization components."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from enum import StrEnum, unique
from pathlib import Path

import structlog

from securesync.application.use_cases.conflict_resolution import DetectConflictUseCase
from securesync.application.use_cases.discover_peers import DiscoverPeersUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import (
    DownloadChunksUseCase,
    UploadChunksUseCase,
)
from securesync.domain.chunking import ChunkingStrategy
from securesync.domain.handshake import SessionCoordinator
from securesync.domain.metadata import FileMetadata, MetadataRepository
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

        self._state = SyncState.IDLE
        self._stats = SyncStats()
        self._active_peers: set[str] = set()
        self._sync_task: asyncio.Task[None] | None = None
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

    async def stop(self) -> None:
        """Stop the synchronization engine gracefully, including peer discovery."""
        self._stop_event.set()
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

        One file failing (e.g. it was deleted from disk after
        `_metadata_repo` last recorded it) is logged and skipped
        rather than aborting the rest of the batch.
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
