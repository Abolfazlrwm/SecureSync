"""Unit tests for tombstone reconciliation (ADR-0030).

The pass prunes a tombstone exactly when two conditions hold at once:

* every required holder has acknowledged holding no copy — the peers
  this device knows about, plus this device itself (``applied`` /
  ``already_deleted`` only; a peer that refused still holds content
  and its absence of an ack keeps the tombstone);
* the *youngest* acknowledgement is older than the retention window —
  so the margin is measured from when the deletion settled, and a
  long-lived swarm re-acknowledging a tombstone cannot push its prune
  date into the future.

Everything else is pinned here too: retention ``0`` disables pruning
entirely, live files are never touched, a row whose ack lookup fails
is skipped without ending the pass, and the periodic loop survives
cancellation.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesync.application.use_cases.tombstone_reconciliation import (
    ReconcileTombstonesUseCase,
)
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.domain.networking import (
    Peer,
    PeerAddress,
    PeerCapabilities,
    PeerIdentity,
)
from securesync.infrastructure.networking.in_memory_peer_repository import (
    InMemoryPeerRepository,
)
from tests.doubles import FakeMetadataRepository, FakeTombstoneAckRepository

#: The clock every test reconciles against; acks are seeded relative to it.
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _peer(device_id: str) -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", 9000),
        capabilities=PeerCapabilities("1.0"),
    )


def _tombstone(path: str) -> FileMetadata:
    return FileMetadata(
        file_path=path,
        version_vector=VersionVector({"device-a": 3}),
        last_modified=NOW - timedelta(days=1),
        is_deleted=True,
    )


def _live_file(path: str) -> FileMetadata:
    return FileMetadata(
        file_path=path,
        version_vector=VersionVector({"device-a": 7}),
        last_modified=NOW - timedelta(days=1),
        is_deleted=False,
    )


def _reconciler(
    metadata: FakeMetadataRepository,
    peers: InMemoryPeerRepository,
    acks: FakeTombstoneAckRepository,
    *,
    device_id: str | None = "device-a",
    retention_days: int = 30,
) -> ReconcileTombstonesUseCase:
    return ReconcileTombstonesUseCase(
        metadata,
        peers,
        acks,
        device_id,
        retention_days=retention_days,
        now=lambda: NOW,
    )


async def _seed_peers(*device_ids: str) -> InMemoryPeerRepository:
    peers = InMemoryPeerRepository()
    for device_id in device_ids:
        await peers.save(_peer(device_id))
    return peers


async def test_prunes_tombstone_every_holder_has_old_acknowledgements() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b", "device-c")
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=40))
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=35))
    acks.seed("gone.txt", "device-c", "already_deleted", NOW - timedelta(days=31))

    report = await _reconciler(metadata, peers, acks).reconcile_once()

    assert report.pruned == ["gone.txt"]
    assert report.examined == 1
    assert report.pending_waiting_for_peers == 0
    assert report.pending_retention == 0
    assert await metadata.get_file_metadata("gone.txt") is None
    assert acks.forgotten == ["gone.txt"]


async def test_keeps_tombstone_while_a_known_peer_has_not_acknowledged() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b", "device-c")
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=90))
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=90))
    # device-c: known, but silent — offline since before the deletion.

    report = await _reconciler(metadata, peers, acks).reconcile_once()

    assert report.pruned == []
    assert report.pending_waiting_for_peers == 1
    assert await metadata.get_file_metadata("gone.txt") is not None
    assert acks.forgotten == []


async def test_keeps_fully_acknowledged_tombstone_within_retention() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b")
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=90))
    # Acknowledged by everyone, but the youngest ack is only 5 days old.
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=5))

    report = await _reconciler(metadata, peers, acks, retention_days=30).reconcile_once()

    assert report.pruned == []
    assert report.pending_retention == 1
    assert await metadata.get_file_metadata("gone.txt") is not None


async def test_self_acknowledgement_younger_than_retention_blocks_pruning() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b")
    acks = FakeTombstoneAckRepository()
    # This device only just applied the tombstone (e.g. a re-deletion
    # of a path whose peers' acks linger from an earlier cycle): the
    # deletion has not settled for *this* holder yet.
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=1))
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=90))

    report = await _reconciler(metadata, peers, acks, retention_days=30).reconcile_once()

    assert report.pruned == []
    assert report.pending_retention == 1


async def test_zero_retention_disables_pruning_entirely() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers()
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=3650))

    report = await _reconciler(metadata, peers, acks, retention_days=0).reconcile_once()

    assert report.disabled is True
    assert report.pruned == []
    assert report.examined == 0
    assert await metadata.get_file_metadata("gone.txt") is not None


async def test_prunes_without_known_peers_once_self_is_old_enough() -> None:
    # The peer repository is in-memory: on a fresh daemon start it is
    # empty, and the tombstone's own holder (self) is the only required
    # acknowledgement. Retention is what stands between this pass and
    # premature pruning — not the peer set.
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers()
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=31))

    report = await _reconciler(metadata, peers, acks, retention_days=30).reconcile_once()

    assert report.pruned == ["gone.txt"]


async def test_without_device_id_only_peers_are_required() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b")
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=40))

    report = await _reconciler(
        metadata, peers, acks, device_id=None, retention_days=30
    ).reconcile_once()

    assert report.pruned == ["gone.txt"]


async def test_live_files_are_never_examined() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_live_file("report.md"))
    peers = await _seed_peers()
    acks = FakeTombstoneAckRepository()

    report = await _reconciler(metadata, peers, acks).reconcile_once()

    assert report.examined == 0
    assert report.pruned == []
    assert await metadata.get_file_metadata("report.md") is not None


async def test_one_failing_ack_lookup_does_not_end_the_pass() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("broken.txt"))
    await metadata.save_file_metadata(_tombstone("fine.txt"))
    peers = await _seed_peers("device-b")

    class ExplodingLookup(FakeTombstoneAckRepository):
        async def acks_for_path(self, file_path: str) -> dict:
            if file_path == "broken.txt":
                raise RuntimeError("disk hiccup")
            return await super().acks_for_path(file_path)

    lookup = ExplodingLookup()
    lookup.seed("fine.txt", "device-a", "applied", NOW - timedelta(days=40))
    lookup.seed("fine.txt", "device-b", "applied", NOW - timedelta(days=40))

    report = await _reconciler(metadata, peers, lookup, retention_days=30).reconcile_once()

    assert report.pruned == ["fine.txt"]
    assert await metadata.get_file_metadata("broken.txt") is not None
    assert await metadata.get_file_metadata("fine.txt") is None


async def test_run_forever_reconciles_immediately_and_stops_on_cancellation() -> None:
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers()
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=40))
    reconciler = _reconciler(metadata, peers, acks, retention_days=30)

    task = asyncio.create_task(reconciler.run_forever(interval_seconds=3600))
    # The first pass runs before the first sleep, so no waiting out the
    # interval is needed for the tombstone to be pruned.
    for _ in range(100):
        if await metadata.get_file_metadata("gone.txt") is None:
            break
        await asyncio.sleep(0.01)

    assert await metadata.get_file_metadata("gone.txt") is None

    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    assert task.cancelled()


async def test_path_is_pruned_once_not_twice(tmp_path: Path) -> None:
    # A path whose tombstone was pruned starts clean: the ack rows are
    # gone with it, so a later re-deletion of the same path is judged
    # on its own acknowledgements.
    metadata = FakeMetadataRepository()
    await metadata.save_file_metadata(_tombstone("gone.txt"))
    peers = await _seed_peers("device-b")
    acks = FakeTombstoneAckRepository()
    acks.seed("gone.txt", "device-a", "applied", NOW - timedelta(days=40))
    acks.seed("gone.txt", "device-b", "applied", NOW - timedelta(days=40))
    use_case = _reconciler(metadata, peers, acks, retention_days=30)

    first = await use_case.reconcile_once()
    assert first.pruned == ["gone.txt"]

    await metadata.save_file_metadata(_tombstone("gone.txt"))
    second = await use_case.reconcile_once()

    assert second.pruned == []
    assert second.pending_waiting_for_peers == 1
