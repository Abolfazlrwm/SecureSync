"""Unit tests for SyncOrchestrator."""

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, call

import pytest

from securesync.application.orchestration import SyncOrchestrator, SyncState
from securesync.application.use_cases.sync_file import SyncFileResult
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.domain.networking import (
    Peer,
    PeerAddress,
    PeerCapabilities,
    PeerIdentity,
    PeerStatus,
)
from tests.doubles import FakeChunkRepository, FakeTombstoneAckRepository


def _peer(device_id: str = "dev-1") -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fingerprint-{device_id}"),
        address=PeerAddress("127.0.0.1", 8080),
        capabilities=PeerCapabilities("1.0"),
        status=PeerStatus.ONLINE,
    )


def _orchestrator(
    metadata_repo: AsyncMock | None = None,
    discovery_use_case: AsyncMock | None = None,
    discovery_enabled: bool = True,
) -> SyncOrchestrator:
    return SyncOrchestrator(
        metadata_repo=metadata_repo or AsyncMock(),
        discovery_use_case=discovery_use_case or AsyncMock(),
        conflict_use_case=AsyncMock(),
        discovery_enabled=discovery_enabled,
    )


@pytest.mark.asyncio
async def test_orchestrator_lifecycle() -> None:
    orchestrator = _orchestrator()

    assert orchestrator.state == SyncState.IDLE

    await orchestrator.start()
    assert orchestrator.state == SyncState.SCANNING

    await orchestrator.pause()
    assert orchestrator.state == SyncState.PAUSED

    await orchestrator.resume()
    assert orchestrator.state == SyncState.SYNCING

    await orchestrator.stop()
    assert orchestrator.state == SyncState.IDLE


@pytest.mark.asyncio
async def test_start_actually_starts_discovery() -> None:
    """`start()` calls through to the real discovery use case, not just a state flag."""
    discovery_use_case = AsyncMock()
    orchestrator = _orchestrator(discovery_use_case=discovery_use_case)

    await orchestrator.start()

    discovery_use_case.start.assert_awaited_once()
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_stop_actually_stops_discovery() -> None:
    """`stop()` calls through to the real discovery use case, not just a state flag."""
    discovery_use_case = AsyncMock()
    orchestrator = _orchestrator(discovery_use_case=discovery_use_case)

    await orchestrator.start()
    await orchestrator.stop()

    discovery_use_case.stop.assert_awaited_once()


@pytest.mark.asyncio
async def test_discovery_disabled_never_touches_discovery() -> None:
    """With `discovery_enabled=False` the daemon runs without mDNS at all.

    For hosts without multicast (containers, CI sandboxes), where a
    zeroconf registration can block and take the whole daemon down.
    Explicit `sync --peer` pushes still work: they only use the TCP
    listeners, which are wired outside the orchestrator.
    """
    discovery_use_case = AsyncMock()
    orchestrator = _orchestrator(discovery_use_case=discovery_use_case, discovery_enabled=False)

    await orchestrator.start()
    assert orchestrator.state == SyncState.SCANNING
    discovery_use_case.start.assert_not_awaited()

    await orchestrator.stop()
    assert orchestrator.state == SyncState.IDLE
    discovery_use_case.stop.assert_not_awaited()


@pytest.mark.asyncio
async def test_handle_peer_discovered_refreshes_file_count_from_metadata_repo() -> None:
    """Discovering a peer reads real file counts from the metadata repository."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("a.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
        FileMetadata("b.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    orchestrator = _orchestrator(metadata_repo=metadata_repo)

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    assert orchestrator.stats.files_processed == 2
    metadata_repo.list_all_files.assert_awaited()
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_transitions_scanning_to_syncing() -> None:
    orchestrator = _orchestrator()

    await orchestrator.start()
    assert orchestrator.state == SyncState.SCANNING

    await orchestrator.handle_peer_discovered(_peer())
    assert orchestrator.state == SyncState.SYNCING

    await orchestrator.stop()


@pytest.mark.asyncio
async def test_sync_loop_reacts_to_peers_returned_by_discovery() -> None:
    """The background loop itself discovers and reacts to online peers, not just direct calls."""
    import asyncio

    discovery_use_case = AsyncMock()
    discovery_use_case.list_online_peers.return_value = [_peer("dev-2")]
    orchestrator = _orchestrator(discovery_use_case=discovery_use_case)

    await orchestrator.start()
    for _ in range(50):
        if orchestrator.state == SyncState.SYNCING:
            break
        await asyncio.sleep(0.01)

    assert orchestrator.state == SyncState.SYNCING
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_stop_returns_promptly_without_waiting_out_the_poll_interval() -> None:
    """stop() must not block for the full poll interval once the loop is mid-sleep."""
    import asyncio
    import time

    orchestrator = _orchestrator()
    await orchestrator.start()
    await asyncio.sleep(0.01)  # let the loop enter its poll wait

    start_time = time.monotonic()
    await orchestrator.stop()
    elapsed = time.monotonic() - start_time

    assert elapsed < 1.0


@pytest.mark.asyncio
async def test_handle_peer_discovered_establishes_a_session_when_coordinator_is_set() -> None:
    """A configured session_coordinator is asked to establish a session for new peers."""
    session_coordinator = AsyncMock()
    orchestrator = SyncOrchestrator(
        metadata_repo=AsyncMock(),
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        session_coordinator=session_coordinator,
    )
    peer = _peer()

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(peer)

    session_coordinator.ensure_session.assert_awaited_once_with(peer)
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_survives_a_failed_session_establishment() -> None:
    """A handshake failure for one peer must not crash discovery of others."""
    session_coordinator = AsyncMock()
    session_coordinator.ensure_session.side_effect = OSError("connection refused")
    orchestrator = SyncOrchestrator(
        metadata_repo=AsyncMock(),
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        session_coordinator=session_coordinator,
    )

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    assert orchestrator.stats.errors_encountered == 1
    assert orchestrator.state == SyncState.SYNCING
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_works_without_a_session_coordinator() -> None:
    """No session_coordinator configured (the default) must not raise."""
    orchestrator = _orchestrator()

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())  # should not raise

    await orchestrator.stop()


def _orchestrator_with_auto_push(
    sync_file_use_case: AsyncMock,
    metadata_repo: AsyncMock | None = None,
    delete_propagator: AsyncMock | None = None,
) -> SyncOrchestrator:
    return SyncOrchestrator(
        metadata_repo=metadata_repo or AsyncMock(),
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        sync_file_use_case=sync_file_use_case,
        sync_root=Path("/sync"),
        chunking_strategy=_chunking_strategy,
        chunk_size=4 * 1024 * 1024,
        delete_propagator=delete_propagator,
    )


# A plain sentinel is enough here — the orchestrator only forwards it
# to SyncFileUseCase.push, which is mocked in every test below.
_chunking_strategy = object()


@pytest.mark.asyncio
async def test_handle_peer_discovered_pushes_every_known_file() -> None:
    """Each locally known file gets pushed once a peer is discovered."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("a.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
        FileMetadata("b.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    sync_file_use_case = AsyncMock()
    sync_file_use_case.push.return_value = SyncFileResult(transferred_count=1)
    orchestrator = _orchestrator_with_auto_push(sync_file_use_case, metadata_repo)
    peer = _peer()

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(peer)

    sync_file_use_case.sync.assert_has_awaits(
        [
            call(peer, Path("/sync"), "a.txt", _chunking_strategy, chunk_size=4 * 1024 * 1024),
            call(peer, Path("/sync"), "b.txt", _chunking_strategy, chunk_size=4 * 1024 * 1024),
        ],
        any_order=True,
    )
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_skips_deleted_files() -> None:
    """A tombstoned file has nothing to push and must be skipped."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("gone.txt", VersionVector({"dev-1": 1}), datetime.now(UTC), is_deleted=True),
    ]
    sync_file_use_case = AsyncMock()
    orchestrator = _orchestrator_with_auto_push(sync_file_use_case, metadata_repo)

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    sync_file_use_case.push.assert_not_awaited()
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_survives_one_failed_push() -> None:
    """One file failing to push must not stop the rest of the batch."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("bad.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
        FileMetadata("good.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    sync_file_use_case = AsyncMock()
    sync_file_use_case.sync.side_effect = [
        OSError("connection refused"),
        SyncFileResult(transferred_count=1),
    ]
    orchestrator = _orchestrator_with_auto_push(sync_file_use_case, metadata_repo)

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    assert sync_file_use_case.sync.await_count == 2
    assert orchestrator.stats.errors_encountered == 1
    assert orchestrator.state == SyncState.SYNCING
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_does_nothing_without_sync_file_use_case() -> None:
    """The do-nothing default (no sync_file_use_case) must not raise or push."""
    orchestrator = _orchestrator()

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())  # should not raise

    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_warns_when_auto_push_misconfigured() -> None:
    """sync_file_use_case without sync_root/chunking_strategy/chunk_size must not push or raise."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("a.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    sync_file_use_case = AsyncMock()
    orchestrator = SyncOrchestrator(
        metadata_repo=metadata_repo,
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        sync_file_use_case=sync_file_use_case,
        # sync_root, chunking_strategy, chunk_size deliberately left unset
    )

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())  # should not raise

    sync_file_use_case.push.assert_not_awaited()
    await orchestrator.stop()


# ---------------------------------------------------------------------------
# Filesystem-watcher entry points (see AutoSyncFileObserver for the caller)
# ---------------------------------------------------------------------------


def _watch_orchestrator(
    sync_file_use_case: AsyncMock | None,
    metadata_repo: AsyncMock | None = None,
    online_peers: list[Peer] | None = None,
    *,
    device_id: str | None = "watch-device",
    chunk_repository: FakeChunkRepository | None = None,
    delete_propagator: AsyncMock | None = None,
    tombstone_acks: FakeTombstoneAckRepository | None = None,
) -> SyncOrchestrator:
    discovery_use_case = AsyncMock()
    discovery_use_case.list_online_peers.return_value = online_peers or []
    repo = metadata_repo or AsyncMock()
    if metadata_repo is None:
        # Default to "this file was never synced before" — the common
        # case for a first watcher event. Tests that pass their own
        # repo configure get_file_metadata themselves.
        repo.get_file_metadata.return_value = None
    return SyncOrchestrator(
        metadata_repo=repo,
        discovery_use_case=discovery_use_case,
        conflict_use_case=AsyncMock(),
        sync_file_use_case=sync_file_use_case,
        sync_root=Path("/sync"),
        chunking_strategy=_chunking_strategy,
        chunk_size=4 * 1024 * 1024,
        device_id=device_id,
        chunk_repository=chunk_repository,
        delete_propagator=delete_propagator,
        tombstone_acks=tombstone_acks,
    )


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_syncs_every_online_peer() -> None:
    """A watched change reaches each online peer through the same sync path."""
    peer_a = _peer("dev-a")
    peer_b = _peer("dev-b")
    sync_file_use_case = AsyncMock()
    sync_file_use_case.sync.return_value = SyncFileResult(transferred_count=2, direction="push")
    orchestrator = _watch_orchestrator(sync_file_use_case, online_peers=[peer_a, peer_b])

    transferred = await orchestrator.sync_path_to_online_peers("report.md")

    assert transferred == 4
    assert sync_file_use_case.sync.await_count == 2
    for awaited in sync_file_use_case.sync.await_args_list:
        assert awaited.args[0] in (peer_a, peer_b)
        assert awaited.args[2] == "report.md"


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_bumps_the_local_version_first() -> None:
    """The device's own counter increments so its edit is causally newer."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = FileMetadata(
        "report.md", VersionVector({"watch-device": 3, "other": 1}), datetime.now(UTC)
    )
    sync_file_use_case = AsyncMock()
    orchestrator = _watch_orchestrator(sync_file_use_case, metadata_repo)

    await orchestrator.sync_path_to_online_peers("report.md")

    metadata_repo.save_file_metadata.assert_awaited_once()
    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.version_vector.counters == {"watch-device": 4, "other": 1}
    assert saved.is_deleted is False


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_without_device_id_still_syncs() -> None:
    """No known device_id means no version bump, but the push still runs."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    sync_file_use_case = AsyncMock()
    orchestrator = _watch_orchestrator(
        sync_file_use_case, metadata_repo, online_peers=[_peer("dev-a")], device_id=None
    )

    await orchestrator.sync_path_to_online_peers("report.md")

    metadata_repo.save_file_metadata.assert_not_awaited()
    sync_file_use_case.sync.assert_awaited_once()


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_with_no_peers_online() -> None:
    """Nobody online: the version still bumps, nothing is transferred."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    sync_file_use_case = AsyncMock()
    orchestrator = _watch_orchestrator(sync_file_use_case, metadata_repo)

    transferred = await orchestrator.sync_path_to_online_peers("report.md")

    assert transferred == 0
    sync_file_use_case.sync.assert_not_awaited()
    metadata_repo.save_file_metadata.assert_awaited_once()


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_survives_one_failing_peer() -> None:
    """One peer failing must not stop the others or raise."""
    peer_a = _peer("dev-a")
    peer_b = _peer("dev-b")
    sync_file_use_case = AsyncMock()
    sync_file_use_case.sync.side_effect = [OSError("refused"), SyncFileResult(1)]
    orchestrator = _watch_orchestrator(sync_file_use_case, online_peers=[peer_a, peer_b])

    transferred = await orchestrator.sync_path_to_online_peers("report.md")

    assert transferred == 1
    assert sync_file_use_case.sync.await_count == 2
    assert orchestrator.stats.errors_encountered == 1


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_without_sync_file_use_case() -> None:
    """The do-nothing default must not raise when the watcher fires."""
    orchestrator = _watch_orchestrator(None)

    assert await orchestrator.sync_path_to_online_peers("report.md") == 0


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_warns_when_misconfigured() -> None:
    """sync_file_use_case without sync_root/strategy/chunk_size must not raise."""
    sync_file_use_case = AsyncMock()
    orchestrator = SyncOrchestrator(
        metadata_repo=AsyncMock(),
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        sync_file_use_case=sync_file_use_case,
    )

    assert await orchestrator.sync_path_to_online_peers("report.md") == 0
    sync_file_use_case.sync.assert_not_awaited()


@pytest.mark.asyncio
async def test_sync_path_to_online_peers_establishes_sessions() -> None:
    """Each online peer gets a session before the sync runs."""
    coordinator = AsyncMock()
    sync_file_use_case = AsyncMock()
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    orchestrator = SyncOrchestrator(
        metadata_repo=metadata_repo,
        discovery_use_case=AsyncMock(),
        conflict_use_case=AsyncMock(),
        session_coordinator=coordinator,
        sync_file_use_case=sync_file_use_case,
        sync_root=Path("/sync"),
        chunking_strategy=_chunking_strategy,
        chunk_size=4 * 1024 * 1024,
        device_id="watch-device",
    )
    orchestrator._discovery_use_case.list_online_peers.return_value = [_peer("dev-a")]

    await orchestrator.sync_path_to_online_peers("report.md")

    coordinator.ensure_session.assert_awaited_once()


@pytest.mark.asyncio
async def test_mark_file_deleted_writes_a_tombstone_bumping_the_counter() -> None:
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = FileMetadata(
        "gone.txt", VersionVector({"watch-device": 2}), datetime.now(UTC)
    )
    orchestrator = _watch_orchestrator(AsyncMock(), metadata_repo)

    await orchestrator.mark_file_deleted("gone.txt")

    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.file_path == "gone.txt"
    assert saved.is_deleted is True
    assert saved.version_vector.counters == {"watch-device": 3}


@pytest.mark.asyncio
async def test_mark_file_deleted_for_an_unknown_file() -> None:
    """A file never synced before still gets a tombstone with a fresh counter."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    orchestrator = _watch_orchestrator(AsyncMock(), metadata_repo)

    await orchestrator.mark_file_deleted("never-synced.txt")

    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.is_deleted is True
    assert saved.version_vector.counters == {"watch-device": 1}


@pytest.mark.asyncio
async def test_mark_file_deleted_discards_the_stale_chunk_cache() -> None:
    """A tombstoned file must stop being served: its baseline goes (ADR-0028)."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    chunk_repository = FakeChunkRepository()
    orchestrator = _watch_orchestrator(
        AsyncMock(), metadata_repo, chunk_repository=chunk_repository
    )

    await orchestrator.mark_file_deleted("gone.txt")

    assert [path.name for path in chunk_repository.discarded] == ["gone.txt"]


@pytest.mark.asyncio
async def test_mark_file_deleted_records_the_self_acknowledgement() -> None:
    """The deleter demonstrably holds no copy — that ack feeds reconciliation (ADR-0030)."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    acks = FakeTombstoneAckRepository()
    orchestrator = _watch_orchestrator(AsyncMock(), metadata_repo, tombstone_acks=acks)

    await orchestrator.mark_file_deleted("gone.txt")

    assert acks.recorded == [("gone.txt", "watch-device", "applied")]


@pytest.mark.asyncio
async def test_mark_file_deleted_survives_a_failing_ack_store() -> None:
    """Ack bookkeeping must never break the deletion itself (ADR-0030)."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    acks = FakeTombstoneAckRepository()

    async def exploding_record(path: str, peer_id: str, reason: str) -> None:
        raise RuntimeError("ack store wedged")

    acks.record_ack = exploding_record  # type: ignore[method-assign]
    orchestrator = _watch_orchestrator(AsyncMock(), metadata_repo, tombstone_acks=acks)

    await orchestrator.mark_file_deleted("gone.txt")

    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.is_deleted is True


@pytest.mark.asyncio
async def test_mark_file_deleted_survives_a_cache_discard_failure() -> None:
    """A stale baseline failing to drop must not lose the tombstone."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None

    class ExplodingChunkRepository(FakeChunkRepository):
        def discard(self, source_path: Path) -> None:
            raise OSError("disk gone")

    orchestrator = _watch_orchestrator(
        AsyncMock(),
        metadata_repo,
        chunk_repository=ExplodingChunkRepository(),
        delete_propagator=None,
    )

    await orchestrator.mark_file_deleted("gone.txt")

    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.is_deleted is True


@pytest.mark.asyncio
async def test_mark_file_deleted_propagates_to_online_peers() -> None:
    """Every online peer hears about the deletion through the propagator."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    peers = [_peer("dev-a"), _peer("dev-b")]
    propagator = AsyncMock()
    propagator.propagate.return_value = 2
    orchestrator = _watch_orchestrator(
        AsyncMock(),
        metadata_repo,
        online_peers=peers,
        delete_propagator=propagator,
    )

    await orchestrator.mark_file_deleted("gone.txt")

    propagator.propagate.assert_awaited_once_with(
        "gone.txt", VersionVector({"watch-device": 1}), peers
    )


@pytest.mark.asyncio
async def test_mark_file_deleted_without_propagator_stays_local() -> None:
    """No propagator wired: the pre-ADR-0028 behavior, tombstone only."""
    metadata_repo = AsyncMock()
    metadata_repo.get_file_metadata.return_value = None
    discovery_use_case = AsyncMock()
    orchestrator = SyncOrchestrator(
        metadata_repo=metadata_repo,
        discovery_use_case=discovery_use_case,
        conflict_use_case=AsyncMock(),
        sync_root=Path("/sync"),
        chunking_strategy=_chunking_strategy,
        chunk_size=4 * 1024 * 1024,
        device_id="watch-device",
    )

    await orchestrator.mark_file_deleted("gone.txt")

    discovery_use_case.list_online_peers.assert_not_awaited()
    saved = metadata_repo.save_file_metadata.await_args.args[0]
    assert saved.is_deleted is True


@pytest.mark.asyncio
async def test_handle_peer_discovered_propagates_tombstones_to_a_new_peer() -> None:
    """A peer that comes online after a deletion learns about it (ADR-0028)."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("gone.txt", VersionVector({"dev-1": 4}), datetime.now(UTC), is_deleted=True),
        FileMetadata("live.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    sync_file_use_case = AsyncMock()
    sync_file_use_case.sync.return_value = SyncFileResult(transferred_count=0)
    propagator = AsyncMock()
    orchestrator = _orchestrator_with_auto_push(
        sync_file_use_case, metadata_repo, delete_propagator=propagator
    )

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    propagator.propagate.assert_awaited_once()
    notify_args = propagator.propagate.await_args.args
    assert notify_args[0] == "gone.txt"
    assert notify_args[1] == VersionVector({"dev-1": 4})
    assert [peer.identity.device_id for peer in notify_args[2]] == ["dev-1"]
    sync_file_use_case.sync.assert_awaited_once()  # only live.txt
    await orchestrator.stop()


@pytest.mark.asyncio
async def test_handle_peer_discovered_survives_a_tombstone_propagation_failure() -> None:
    """A tombstone notification failing must not stop the content pushes."""
    metadata_repo = AsyncMock()
    metadata_repo.list_all_files.return_value = [
        FileMetadata("gone.txt", VersionVector({"dev-1": 4}), datetime.now(UTC), is_deleted=True),
        FileMetadata("live.txt", VersionVector({"dev-1": 1}), datetime.now(UTC)),
    ]
    sync_file_use_case = AsyncMock()
    sync_file_use_case.sync.return_value = SyncFileResult(transferred_count=1)
    propagator = AsyncMock()
    propagator.propagate.side_effect = OSError("peer unreachable")
    orchestrator = _orchestrator_with_auto_push(
        sync_file_use_case, metadata_repo, delete_propagator=propagator
    )

    await orchestrator.start()
    await orchestrator.handle_peer_discovered(_peer())

    sync_file_use_case.sync.assert_awaited_once()  # live.txt still pushed
    assert orchestrator.stats.errors_encountered == 1
    await orchestrator.stop()
