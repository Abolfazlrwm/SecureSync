"""Unit tests for AutoSyncFileObserver.

The observer is the bridge between filesystem events and the
orchestrator's sync path. These tests pin down the translation rules:
what gets synced, what becomes a tombstone, and what is ignored —
using a fake ``SyncTrigger`` so no networking or real orchestrator is
involved (the orchestrator side has its own tests in
``tests/unit/application/test_orchestration.py`` and the full
watch-to-TCP path runs in
``tests/integration/test_watch_triggered_sync.py``).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest

from securesync.application.observers.auto_sync_observer import AutoSyncFileObserver
from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.domain.events import FileSystemEvent, FileSystemEventType


class FakeSyncTrigger:
    """Records every call the observer makes, with controllable timing."""

    def __init__(self) -> None:
        self.synced: list[str] = []
        self.deleted: list[str] = []
        self.delay_seconds: float = 0.0
        self.result_chunks: int = 0

    async def sync_path_to_online_peers(self, relative_path: str) -> int:
        if self.delay_seconds:
            await asyncio.sleep(self.delay_seconds)
        self.synced.append(relative_path)
        return self.result_chunks

    async def mark_file_deleted(self, relative_path: str) -> None:
        self.deleted.append(relative_path)


def _observer(root: Path, trigger: FakeSyncTrigger) -> AutoSyncFileObserver:
    return AutoSyncFileObserver(trigger, root)


def _event(
    event_type: FileSystemEventType,
    src: Path,
    *,
    dest: Path | None = None,
    is_directory: bool = False,
) -> FileSystemEvent:
    return FileSystemEvent(
        event_type=event_type,
        src_path=src,
        is_directory=is_directory,
        timestamp=datetime.now(UTC),
        dest_path=dest,
    )


@pytest.mark.asyncio
async def test_created_file_is_synced(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "report.md").write_text("content")

    await observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / "report.md"))

    assert trigger.synced == ["report.md"]
    assert trigger.deleted == []


@pytest.mark.asyncio
async def test_modified_file_is_synced(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "notes.txt").write_text("v1")

    await observer.on_file_event(_event(FileSystemEventType.MODIFIED, tmp_path / "notes.txt"))

    assert trigger.synced == ["notes.txt"]


@pytest.mark.asyncio
async def test_directory_events_are_ignored(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "subdir").mkdir()

    await observer.on_file_event(
        _event(FileSystemEventType.CREATED, tmp_path / "subdir", is_directory=True)
    )
    await observer.on_file_event(
        _event(FileSystemEventType.MODIFIED, tmp_path / "subdir", is_directory=True)
    )

    assert trigger.synced == []
    assert trigger.deleted == []


@pytest.mark.asyncio
async def test_deleted_file_becomes_a_tombstone_not_a_sync(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)

    await observer.on_file_event(_event(FileSystemEventType.DELETED, tmp_path / "gone.txt"))

    assert trigger.deleted == ["gone.txt"]
    assert trigger.synced == []


@pytest.mark.asyncio
async def test_delete_echo_from_applying_a_peers_delete_is_suppressed(tmp_path: Path) -> None:
    """Removing a file because a *peer* said so must not re-propagate (ADR-0028).

    The remote-delete applier records the path in ``received_files``
    before it unlinks, so the DELETED event the watcher fires lands in
    the suppression window and never reaches ``mark_file_deleted`` —
    otherwise this device would bump its own counter over the
    acknowledged tombstone and broadcast the deletion back to its
    author.
    """
    trigger = FakeSyncTrigger()
    registry = RecentlyReceivedFiles()
    registry.record("gone.txt")
    observer = AutoSyncFileObserver(trigger, tmp_path, received_files=registry)

    await observer.on_file_event(_event(FileSystemEventType.DELETED, tmp_path / "gone.txt"))

    assert trigger.deleted == []
    assert trigger.synced == []


@pytest.mark.asyncio
async def test_rename_inside_root_syncs_destination_and_tombstones_source(
    tmp_path: Path,
) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "new-name.md").write_text("moved")

    await observer.on_file_event(
        _event(
            FileSystemEventType.MOVED,
            tmp_path / "old-name.md",
            dest=tmp_path / "new-name.md",
        )
    )

    assert trigger.deleted == ["old-name.md"]
    assert trigger.synced == ["new-name.md"]


@pytest.mark.asyncio
async def test_move_out_of_root_only_tombstones_the_source(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)

    await observer.on_file_event(
        _event(
            FileSystemEventType.MOVED,
            tmp_path / "leaving.txt",
            dest=Path(tmp_path.parent / "elsewhere" / "leaving.txt"),
        )
    )

    assert trigger.deleted == ["leaving.txt"]
    assert trigger.synced == []


@pytest.mark.asyncio
async def test_move_into_root_only_syncs_the_destination(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "arriving.txt").write_text("new")

    await observer.on_file_event(
        _event(
            FileSystemEventType.MOVED,
            Path(tmp_path.parent / "elsewhere" / "arriving.txt"),
            dest=tmp_path / "arriving.txt",
        )
    )

    assert trigger.synced == ["arriving.txt"]
    assert trigger.deleted == []


@pytest.mark.asyncio
async def test_hidden_files_are_ignored(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / ".secret").write_text("x")

    await observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / ".secret"))

    assert trigger.synced == []


@pytest.mark.asyncio
async def test_editor_temporaries_are_ignored(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    for name in ("report.md.tmp", "report.md.swp", "report.md~"):
        (tmp_path / name).write_text("x")

    for name in ("report.md.tmp", "report.md.swp", "report.md~"):
        await observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / name))

    assert trigger.synced == []


@pytest.mark.asyncio
async def test_paths_outside_the_sync_root_are_ignored(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)

    outside = tmp_path.parent / "not-in-root.txt"
    outside.write_text("x")
    await observer.on_file_event(_event(FileSystemEventType.CREATED, outside))

    assert trigger.synced == []


@pytest.mark.asyncio
async def test_event_for_a_file_that_no_longer_exists_is_ignored(tmp_path: Path) -> None:
    """A CREATED event for a since-deleted path must not raise or sync.

    Watchdog can deliver events after the file is gone again (editor
    write patterns, for instance); the observer has nothing to sync
    and should treat that as a no-op.
    """
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)

    await observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / "never-was.txt"))

    assert trigger.synced == []


@pytest.mark.asyncio
async def test_an_event_burst_for_one_file_collapses_into_at_most_two_syncs(
    tmp_path: Path,
) -> None:
    """One write's event burst resolves to at most two syncs, never one per event."""
    trigger = FakeSyncTrigger()
    trigger.delay_seconds = 0.05
    observer = _observer(tmp_path, trigger)
    (tmp_path / "busy.txt").write_text("version 1")

    await asyncio.gather(
        observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / "busy.txt")),
        observer.on_file_event(_event(FileSystemEventType.MODIFIED, tmp_path / "busy.txt")),
        observer.on_file_event(_event(FileSystemEventType.MODIFIED, tmp_path / "busy.txt")),
    )

    assert 1 <= len(trigger.synced) <= 2
    assert set(trigger.synced) == {"busy.txt"}


@pytest.mark.asyncio
async def test_an_event_during_a_sync_is_requeued_and_sees_the_newest_bytes(
    tmp_path: Path,
) -> None:
    """A newer event during a running sync must not be dropped.

    The running sync reads the file's bytes when it runs; an edit that
    lands after that read would be lost if the newer event were simply
    ignored. It must schedule one more sync, which reads the newer
    bytes and pushes them.
    """

    class ReadingSyncTrigger(FakeSyncTrigger):
        """Records the file's content at sync time, like a real push would."""

        def __init__(self, root: Path) -> None:
            super().__init__()
            self.root = root
            self.content_seen: list[str] = []

        async def sync_path_to_online_peers(self, relative_path: str) -> int:
            self.content_seen.append((self.root / relative_path).read_text())
            await asyncio.sleep(0.05)
            self.synced.append(relative_path)
            return 0

    trigger = ReadingSyncTrigger(tmp_path)
    observer = _observer(tmp_path, trigger)
    (tmp_path / "busy.txt").write_text("version 1")

    first_sync = asyncio.create_task(
        observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / "busy.txt"))
    )
    await asyncio.sleep(0.02)  # let the first sync enter and read v1
    (tmp_path / "busy.txt").write_text("version 2")
    second_sync = asyncio.create_task(
        observer.on_file_event(_event(FileSystemEventType.MODIFIED, tmp_path / "busy.txt"))
    )
    await asyncio.gather(first_sync, second_sync)

    assert trigger.content_seen == ["version 1", "version 2"]


@pytest.mark.asyncio
async def test_subdirectory_files_sync_with_their_relative_path(tmp_path: Path) -> None:
    trigger = FakeSyncTrigger()
    observer = _observer(tmp_path, trigger)
    nested = tmp_path / "2026" / "reports"
    nested.mkdir(parents=True)
    (nested / "q3.md").write_text("x")

    await observer.on_file_event(_event(FileSystemEventType.CREATED, nested / "q3.md"))

    assert trigger.synced == ["2026/reports/q3.md"]


@pytest.mark.asyncio
async def test_a_failing_trigger_does_not_escape_the_observer(tmp_path: Path) -> None:
    """A sync failure is logged, not raised — the daemon must survive it."""

    class ExplodingTrigger(FakeSyncTrigger):
        async def sync_path_to_online_peers(self, relative_path: str) -> int:
            raise RuntimeError("peer went away mid-handshake")

    trigger = ExplodingTrigger()
    observer = _observer(tmp_path, trigger)
    (tmp_path / "report.md").write_text("content")

    await observer.on_file_event(_event(FileSystemEventType.CREATED, tmp_path / "report.md"))

    assert trigger.synced == []
