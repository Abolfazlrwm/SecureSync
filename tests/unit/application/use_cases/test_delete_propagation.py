"""Unit tests for delete propagation (ADR-0028).

Covers both halves of the exchange:

* ``PropagateDeletionUseCase`` — the deleting side: per-peer best
  effort, refusal is not an error, one failing peer does not stop the
  others, and an empty (lineage-less) tombstone vector is refused
  locally without touching the network.
* ``RemoteDeleteApplier`` — the receiving side's policy: apply when
  the peer's delete is causally newer, refuse when this device's own
  edit is newer or concurrent, refuse lineage-less notifications,
  never delete a directory, record the echo suppression *before* the
  unlink, and drop the chunk baseline of anything it tombstones.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.application.use_cases.delete_propagation import (
    ALREADY_DELETED,
    APPLIED,
    CONCURRENT_EDIT_KEPT,
    LOCAL_NEWER,
    PATH_IS_DIRECTORY,
    UNVERSIONED_DELETE_REFUSED,
    PropagateDeletionUseCase,
    RemoteDeleteApplier,
)
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.domain.networking import (
    Peer,
    PeerAddress,
    PeerCapabilities,
    PeerIdentity,
)
from tests.doubles import (
    FakeChunkRepository,
    FakeManifestExchangeTransport,
    FakeMetadataRepository,
    FakeTombstoneAckRepository,
)


def _peer(device_id: str) -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", 9000),
        capabilities=PeerCapabilities("1.0"),
    )


def _content_metadata(path: str, vector: VersionVector) -> FileMetadata:
    return FileMetadata(
        file_path=path,
        version_vector=vector,
        last_modified=datetime.now(UTC),
        is_deleted=False,
    )


def _tombstone_metadata(path: str, vector: VersionVector) -> FileMetadata:
    return FileMetadata(
        file_path=path,
        version_vector=vector,
        last_modified=datetime.now(UTC),
        is_deleted=True,
    )


# --------------------------------------------------------------------------
# PropagateDeletionUseCase
# --------------------------------------------------------------------------


async def test_empty_tombstone_vector_is_refused_without_network_calls() -> None:
    exchange = FakeManifestExchangeTransport()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a")

    applied = await use_case.propagate("gone.txt", VersionVector(), [_peer("device-b")])

    assert applied == 0
    assert exchange.delete_calls == []


async def test_counts_peers_that_applied_the_deletion() -> None:
    exchange = FakeManifestExchangeTransport()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a")
    peers = [_peer("device-b"), _peer("device-c")]

    applied = await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), peers)

    assert applied == 2
    assert [(device, path) for device, path, _ in exchange.delete_calls] == [
        ("device-b", "gone.txt"),
        ("device-c", "gone.txt"),
    ]


async def test_seeded_refusal_is_not_counted() -> None:
    exchange = FakeManifestExchangeTransport()
    exchange.delete_acks["device-b"] = (False, LOCAL_NEWER)
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a")

    applied = await use_case.propagate(
        "gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")]
    )

    assert applied == 0


async def test_one_failing_peer_does_not_stop_the_others() -> None:
    exchange = FakeManifestExchangeTransport()
    exchange.notify_delete = _raise_for("device-b", exchange.notify_delete)  # type: ignore[method-assign]
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a")
    peers = [_peer("device-b"), _peer("device-c")]

    applied = await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), peers)

    assert applied == 1
    # device-b's notification raised before reaching the transport's
    # recording; device-c must still have been notified and applied.
    assert [device for device, _, _ in exchange.delete_calls] == ["device-c"]


def _raise_for(device_id: str, original):  # type: ignore[no-untyped-def]
    async def wrapper(peer, relative_path, tombstone_vector):  # type: ignore[no-untyped-def]
        if peer.device_id == device_id:
            raise OSError("peer unreachable")
        return await original(peer, relative_path, tombstone_vector)

    return wrapper


# --------------------------------------------------------------------------
# RemoteDeleteApplier
# --------------------------------------------------------------------------


def _applier(
    tmp_path: Path,
    metadata_repo: FakeMetadataRepository,
    chunk_repository: FakeChunkRepository | None = None,
    received_files: RecentlyReceivedFiles | None = None,
) -> RemoteDeleteApplier:
    return RemoteDeleteApplier(
        metadata_repo,
        chunk_repository or FakeChunkRepository(),
        tmp_path / "sync",
        device_id="device-b",
        received_files=received_files,
    )


async def test_refuses_a_notification_without_a_version_vector(tmp_path: Path) -> None:
    (tmp_path / "sync").mkdir()
    (tmp_path / "sync" / "gone.txt").write_bytes(b"data")
    metadata_repo = FakeMetadataRepository()
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector())

    assert (deleted, reason) == (False, UNVERSIONED_DELETE_REFUSED)
    assert (tmp_path / "sync" / "gone.txt").exists()


async def test_refuses_a_path_outside_the_sync_root(tmp_path: Path) -> None:
    metadata_repo = FakeMetadataRepository()
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("../outside.txt", VersionVector({"a": 1}))

    assert (deleted, reason) == (False, "unsafe_path")


async def test_applies_when_the_tombstone_is_causally_newer(tmp_path: Path) -> None:
    sync = tmp_path / "sync"
    sync.mkdir()
    (sync / "gone.txt").write_bytes(b"old content")
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _content_metadata("gone.txt", VersionVector({"device-a": 2}))
    )
    chunks = FakeChunkRepository()
    received = RecentlyReceivedFiles()
    applier = _applier(tmp_path, metadata_repo, chunks, received)

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (True, APPLIED)
    assert not (sync / "gone.txt").exists()
    saved = await metadata_repo.get_file_metadata("gone.txt")
    assert saved is not None and saved.is_deleted
    # The tombstone merges the local lineage with the sender's vector —
    # no bump of this device's own counter (it did not change the file).
    assert saved.version_vector.counters == {"device-a": 3}
    assert chunks.discarded, "the stale chunk baseline must be dropped"
    assert received.should_skip("gone.txt"), "watcher echo must be suppressed"


async def test_applies_for_a_file_this_device_never_knew(tmp_path: Path) -> None:
    metadata_repo = FakeMetadataRepository()
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("never-had.txt", VersionVector({"device-a": 1}))

    assert (deleted, reason) == (True, APPLIED)
    saved = await metadata_repo.get_file_metadata("never-had.txt")
    assert saved is not None and saved.is_deleted
    assert saved.version_vector.counters == {"device-a": 1}


async def test_refuses_when_the_local_edit_is_causally_newer(tmp_path: Path) -> None:
    sync = tmp_path / "sync"
    sync.mkdir()
    (sync / "kept.txt").write_bytes(b"my newer edit")
    metadata_repo = FakeMetadataRepository()
    # A strict descendant of the tombstone's lineage: this device saw
    # the deletion state ({device-a: 3}) and then edited on top of it.
    await metadata_repo.save_file_metadata(
        _content_metadata("kept.txt", VersionVector({"device-a": 3, "device-b": 1}))
    )
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("kept.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (False, LOCAL_NEWER)
    assert (sync / "kept.txt").read_bytes() == b"my newer edit"


async def test_refuses_a_concurrent_edit(tmp_path: Path) -> None:
    sync = tmp_path / "sync"
    sync.mkdir()
    (sync / "kept.txt").write_bytes(b"concurrent edit")
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _content_metadata("kept.txt", VersionVector({"device-b": 4}))
    )
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("kept.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (False, CONCURRENT_EDIT_KEPT)
    assert (sync / "kept.txt").exists()


async def test_refuses_to_delete_a_directory(tmp_path: Path) -> None:
    sync = tmp_path / "sync"
    (sync / "subdir").mkdir(parents=True)
    metadata_repo = FakeMetadataRepository()
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("subdir", VersionVector({"device-a": 1}))

    assert (deleted, reason) == (False, PATH_IS_DIRECTORY)
    assert (sync / "subdir").is_dir()


async def test_is_idempotent_for_an_already_tombstoned_file(tmp_path: Path) -> None:
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _tombstone_metadata("gone.txt", VersionVector({"device-a": 3}))
    )
    applier = _applier(tmp_path, metadata_repo)

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (True, ALREADY_DELETED)


async def test_accepts_content_that_strictly_dominates_a_tombstone() -> None:
    # The receive path's guard: an edit made causally after the delete
    # overrides the tombstone; anything ambiguous does not.
    from securesync.application.use_cases.receive_pushed_files import (
        ReceivePushedFilesUseCase,
    )

    assert ReceivePushedFilesUseCase._beats_tombstone(
        VersionVector({"device-a": 3, "device-b": 1}), VersionVector({"device-a": 3})
    )
    assert not ReceivePushedFilesUseCase._beats_tombstone(
        VersionVector({"device-a": 3}), VersionVector({"device-a": 3})
    )
    assert not ReceivePushedFilesUseCase._beats_tombstone(
        VersionVector({"device-a": 2}), VersionVector({"device-a": 3})
    )
    assert not ReceivePushedFilesUseCase._beats_tombstone(
        VersionVector({"device-b": 9}), VersionVector({"device-a": 3})
    )
    assert not ReceivePushedFilesUseCase._beats_tombstone(None, VersionVector({"device-a": 3}))


@pytest.mark.parametrize(
    ("local", "tombstone", "expected"),
    [
        ({"device-a": 2}, {"device-a": 3}, True),  # tombstone dominates → apply
        ({"device-a": 3}, {"device-a": 3}, True),  # equal → apply (unreachable in practice)
        ({"device-a": 4}, {"device-a": 3}, False),  # local strictly newer → keep
    ],
)
def test_policy_table(
    tmp_path: Path, local: dict[str, int], tombstone: dict[str, int], expected: bool
) -> None:
    """The delete-vs-edit comparison in one table."""
    from securesync.domain.conflict import VersionVector as VV

    local_vector, tombstone_vector = VV(local), VV(tombstone)
    concurrent = local_vector.is_concurrent(tombstone_vector)
    local_newer = tombstone_vector <= local_vector and local_vector != tombstone_vector
    applied = not (concurrent or local_newer)
    assert applied is expected


# --------------------------------------------------------------------------
# Tombstone acknowledgement recording (ADR-0030)
# --------------------------------------------------------------------------


async def test_propagate_records_acks_for_peers_that_applied() -> None:
    exchange = FakeManifestExchangeTransport()
    acks = FakeTombstoneAckRepository()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a", ack_store=acks)

    await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")])

    assert acks.recorded == [("gone.txt", "device-b", "applied")]
    stored = await acks.acks_for_path("gone.txt")
    assert set(stored) == {"device-b"}


async def test_propagate_records_an_already_deleted_answer_too() -> None:
    """``already_deleted`` proves the peer holds no copy — it counts."""
    exchange = FakeManifestExchangeTransport()
    exchange.delete_acks["device-b"] = (True, ALREADY_DELETED)
    acks = FakeTombstoneAckRepository()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a", ack_store=acks)

    await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")])

    assert acks.recorded == [("gone.txt", "device-b", ALREADY_DELETED)]


async def test_propagate_records_nothing_for_a_refusing_peer() -> None:
    """A peer that kept its copy must never count as 'holds no copy'."""
    exchange = FakeManifestExchangeTransport()
    exchange.delete_acks["device-b"] = (False, LOCAL_NEWER)
    acks = FakeTombstoneAckRepository()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a", ack_store=acks)

    await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")])

    assert acks.recorded == []
    assert await acks.acks_for_path("gone.txt") == {}


async def test_propagate_records_nothing_for_an_unreachable_peer() -> None:
    exchange = FakeManifestExchangeTransport()
    exchange.notify_delete = _raise_for("device-b", exchange.notify_delete)  # type: ignore[assignment]
    acks = FakeTombstoneAckRepository()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a", ack_store=acks)

    await use_case.propagate("gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")])

    assert acks.recorded == []


async def test_propagate_without_an_ack_store_still_propagates() -> None:
    """``None`` keeps the minimal 1.8 wiring: logging only, no bookkeeping."""
    exchange = FakeManifestExchangeTransport()
    use_case = PropagateDeletionUseCase(exchange, device_id="device-a")

    applied = await use_case.propagate(
        "gone.txt", VersionVector({"device-a": 1}), [_peer("device-b")]
    )

    assert applied == 1
    assert exchange.delete_calls == [("device-b", "gone.txt", VersionVector({"device-a": 1}))]


async def test_applier_records_a_self_ack_when_it_applies(tmp_path: Path) -> None:
    sync = tmp_path / "sync"
    sync.mkdir()
    (sync / "gone.txt").write_bytes(b"old content")
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _content_metadata("gone.txt", VersionVector({"device-a": 2}))
    )
    acks = FakeTombstoneAckRepository()
    applier = RemoteDeleteApplier(
        metadata_repo,
        FakeChunkRepository(),
        sync,
        device_id="device-b",
        ack_store=acks,
    )

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (True, APPLIED)
    assert acks.recorded == [("gone.txt", "device-b", APPLIED)]


async def test_applier_records_a_self_ack_when_already_deleted(tmp_path: Path) -> None:
    """An idempotent re-acknowledgement still proves this device holds no copy."""
    sync = tmp_path / "sync"
    sync.mkdir()
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _tombstone_metadata("gone.txt", VersionVector({"device-a": 3}))
    )
    acks = FakeTombstoneAckRepository()
    applier = RemoteDeleteApplier(
        metadata_repo,
        FakeChunkRepository(),
        sync,
        device_id="device-b",
        ack_store=acks,
    )

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert (deleted, reason) == (True, ALREADY_DELETED)
    assert acks.recorded == [("gone.txt", "device-b", ALREADY_DELETED)]


async def test_applier_records_nothing_when_it_refuses(tmp_path: Path) -> None:
    """A refused notification leaves this device holding content — no ack."""
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _content_metadata("gone.txt", VersionVector({"device-b": 9}))
    )
    acks = FakeTombstoneAckRepository()
    applier = RemoteDeleteApplier(
        metadata_repo,
        FakeChunkRepository(),
        tmp_path / "sync",
        device_id="device-b",
        ack_store=acks,
    )

    deleted, reason = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert deleted is False
    assert acks.recorded == []


async def test_applier_without_a_device_id_records_no_self_ack(tmp_path: Path) -> None:
    """No identity, no self-acknowledgement — there is nobody to credit."""
    sync = tmp_path / "sync"
    sync.mkdir()
    (sync / "gone.txt").write_bytes(b"old content")
    metadata_repo = FakeMetadataRepository()
    await metadata_repo.save_file_metadata(
        _content_metadata("gone.txt", VersionVector({"device-a": 2}))
    )
    acks = FakeTombstoneAckRepository()
    applier = RemoteDeleteApplier(
        metadata_repo,
        FakeChunkRepository(),
        sync,
        device_id=None,
        ack_store=acks,
    )

    deleted, _ = await applier.handle_delete("gone.txt", VersionVector({"device-a": 3}))

    assert deleted is True
    assert acks.recorded == []
