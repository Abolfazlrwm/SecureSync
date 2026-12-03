"""Observer that syncs a changed file to every online peer.

This is the composition-root-facing consumer of the ``FileWatcher``
port (ADR-0006): when the daemon's watcher reports a create, modify,
delete, or move inside the sync directory, this observer hands the
affected file to :class:`~securesync.application.orchestration.SyncOrchestrator`,
which runs the same version-aware sync toward each online peer that
peer discovery uses (ADR-0023/0024).

It deliberately contains no networking and no crypto — its whole job
is translating filesystem events into orchestrator calls, with the
guardrails a filesystem needs but a use case does not:

- events about directories are ignored;
- events for paths outside the sync root are ignored (the watcher
  only watches the sync root, but ``MOVED`` events can name a source
  that used to be inside it);
- hidden files (``.name``) and common editor temporaries are ignored,
  so ``report.md`` syncing is not polluted by ``.report.md.swp``;
- rapid duplicate events for the same file collapse into one sync:
  a push always reads the file's current bytes, so only the last
  event's content matters.

Deletions propagate (ADR-0028): a deletion writes a tombstone into
the metadata store and — through the orchestrator's delete
propagator — notifies every online peer. The tombstone also reaches
peers that come online later, via the discovery-time propagation in
``SyncOrchestrator._auto_push_known_files``. Deletion events the
device itself caused by *applying* a peer's delete notification are
suppressed through ``received_files`` so this device does not
re-propagate its own echo.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

import structlog

from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.domain.events import FileSystemEvent, FileSystemEventType

logger = structlog.get_logger(__name__)

#: Filename suffixes treated as editor/OS temporaries, never synced.
_TEMPORARY_SUFFIXES = (".tmp", ".swp", ".swo", "~", ".part")


class SyncTrigger(Protocol):
    """What the observer needs from the orchestrator.

    A structural type (:class:`~typing.Protocol`) rather than a
    concrete base class, so the real orchestrator satisfies it
    implicitly and tests can supply a fake without importing the
    (much heavier) real orchestrator into every unit test.
    """

    async def sync_path_to_online_peers(self, relative_path: str) -> int:
        """Sync ``relative_path`` with every currently-online peer."""
        ...

    async def mark_file_deleted(self, relative_path: str) -> None:
        """Record a local deletion of ``relative_path`` as a tombstone."""
        ...


class AutoSyncFileObserver:
    """``FileSystemEventObserver`` that keeps online peers up to date.

    Files whose latest change came from a peer (a received push or a
    pull, recorded in ``received_files``) are skipped: syncing them
    again would be a no-op transfer, but the version bump that comes
    with it would corrupt the causal history — see
    ``application/received_file_registry`` for the full story.

    Args:
        sync_trigger: The orchestrator-facing API to call for each
            event (usually a ``SyncOrchestrator``).
        sync_root: The directory being watched. Events are normalized
            to paths relative to it, which is the identifier both
            devices share (ADR-0022).
        received_files: Registry of peer-driven writes to skip.
    """

    def __init__(
        self,
        sync_trigger: SyncTrigger,
        sync_root: Path,
        received_files: RecentlyReceivedFiles | None = None,
    ) -> None:
        """Initialize the observer with its trigger, sync root, and registry."""
        self._sync_trigger = sync_trigger
        self._sync_root = sync_root.resolve()  # noqa: ASYNC240 — one-off constructor call
        self._received_files = received_files
        self._in_flight: set[str] = set()
        self._requeue: set[str] = set()

    async def on_file_event(self, event: FileSystemEvent) -> None:
        """Translate one filesystem event into sync work.

        Failures are logged and swallowed: the watcher already
        isolates observer errors, and a failed push must never take
        the daemon down — the next event for the same file retries.
        """
        try:
            await self._handle_event(event)
        except Exception as e:  # noqa: BLE001 — an observer bug must not kill the daemon
            logger.error(
                "auto_sync_event_failed",
                event_type=event.event_type.value,
                path=str(event.src_path),
                error=str(e),
            )

    async def _handle_event(self, event: FileSystemEvent) -> None:
        """Dispatch one event; see the module docstring for the rules."""
        if event.is_directory:
            return

        if event.event_type is FileSystemEventType.MOVED:
            # A move is a deletion of the source plus a creation of the
            # destination, each handled only when its own side is
            # inside the sync root (a move *out of* the root deletes;
            # a move *into* it creates; a rename inside does both).
            await self._on_deleted(event.src_path)
            if event.dest_path is not None:
                await self._on_changed(event.dest_path)
            return

        if event.event_type is FileSystemEventType.DELETED:
            await self._on_deleted(event.src_path)
            return

        await self._on_changed(event.src_path)

    async def _on_changed(self, absolute_path: Path | None) -> None:
        """Sync one created/modified file to all online peers.

        Events that arrive while a sync for the same file is already
        running are not dropped: the running sync may have already
        read the file's older bytes, so the newer event is requeued
        and one extra sync runs afterwards, reading the newest bytes.
        What this collapses is the burst of events one write produces
        — they all resolve to at most two syncs, never one per event.
        """
        relative = self._relative_if_syncable(absolute_path)
        if relative is None:
            return
        if self._received_files is not None and self._received_files.should_skip(relative):
            logger.debug("auto_sync_skipped_received_echo", relative_path=relative)
            return
        if relative in self._in_flight:
            self._requeue.add(relative)
            logger.debug("auto_sync_requeued", relative_path=relative)
            return

        while True:
            self._in_flight.add(relative)
            try:
                transferred = await self._sync_trigger.sync_path_to_online_peers(relative)
            finally:
                self._in_flight.discard(relative)
            if relative not in self._requeue:
                break
            self._requeue.discard(relative)

        logger.info(
            "auto_sync_completed",
            relative_path=relative,
            chunks_transferred=transferred,
        )

    async def _on_deleted(self, absolute_path: Path | None) -> None:
        """Record one deleted file as a local tombstone (and propagate it)."""
        relative = self._relative_if_syncable(absolute_path, must_exist=False)
        if relative is None:
            return
        if self._received_files is not None and self._received_files.should_skip(relative):
            # The deletion this event reports is this device applying a
            # *peer's* delete notification (ADR-0028). Re-tombstoning
            # it would bump the local counter over the acknowledged
            # vector and re-broadcast the deletion to its author.
            logger.debug("auto_sync_skipped_deleted_echo", relative_path=relative)
            return
        await self._sync_trigger.mark_file_deleted(relative)

    def _relative_if_syncable(
        self, absolute_path: Path | None, *, must_exist: bool = True
    ) -> str | None:
        """Normalize an event path to a syncable relative path, or ``None``.

        ``None`` means "not our business": a directory, a path outside
        the sync root, or a hidden/temporary file. For deletions
        (``must_exist=False``) the file is already gone, so no
        existence check is possible — the tombstone is written based
        on the path alone.
        """
        if absolute_path is None:
            return None
        try:
            resolved = absolute_path.resolve()  # noqa: ASYNC240 — event handling, not a hot loop
            relative = resolved.relative_to(self._sync_root).as_posix()
        except ValueError:
            return None
        if not relative or relative == ".":
            return None
        name = resolved.name
        if name.startswith(".") or name.endswith(_TEMPORARY_SUFFIXES):
            logger.debug("auto_sync_ignored_path", relative_path=relative)
            return None
        if must_exist and not resolved.is_file():
            return None
        return relative
