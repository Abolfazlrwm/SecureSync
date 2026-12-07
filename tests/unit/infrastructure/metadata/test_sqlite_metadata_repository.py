"""Unit tests for SqliteMetadataRepository."""

import asyncio
import sqlite3
from datetime import UTC, datetime

import pytest
import pytest_asyncio

from securesync.domain.chunk import ChunkHash, ChunkMetadata
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.infrastructure.metadata.sqlite_metadata_repository import (
    SqliteMetadataRepository,
    SqliteTombstoneAckRepository,
)


@pytest_asyncio.fixture
async def repo(tmp_path):
    db_path = str(tmp_path / "test_metadata.db")
    repo = SqliteMetadataRepository(db_path)
    await repo.connect()
    yield repo
    await repo.close()


@pytest.mark.asyncio
async def test_save_and_get_file_metadata(repo):
    metadata = FileMetadata(
        file_path="test.txt",
        version_vector=VersionVector({"dev-1": 1}),
        last_modified=datetime.now(UTC),
        chunks=[
            ChunkMetadata(
                chunk_id="c1",
                index=0,
                size=10,
                offset=0,
                chunk_hash=ChunkHash("sha256", "a" * 64),
            )
        ],
    )

    await repo.save_file_metadata(metadata)
    retrieved = await repo.get_file_metadata("test.txt")

    assert retrieved is not None
    assert retrieved.file_path == "test.txt"
    assert retrieved.version_vector.counters == {"dev-1": 1}
    assert len(retrieved.chunks) == 1
    assert retrieved.chunks[0].chunk_id == "c1"


@pytest.mark.asyncio
async def test_list_all_files(repo):
    m1 = FileMetadata("f1.txt", VersionVector(), datetime.now(UTC))
    m2 = FileMetadata("f2.txt", VersionVector(), datetime.now(UTC))

    await repo.save_file_metadata(m1)
    await repo.save_file_metadata(m2)

    files = await repo.list_all_files()
    assert len(files) == 2
    paths = {f.file_path for f in files}
    assert paths == {"f1.txt", "f2.txt"}


@pytest.mark.asyncio
async def test_delete_file_metadata(repo):
    m = FileMetadata("f1.txt", VersionVector(), datetime.now(UTC))
    await repo.save_file_metadata(m)

    await repo.delete_file_metadata("f1.txt")
    retrieved = await repo.get_file_metadata("f1.txt")
    assert retrieved is None


# ---------------------------------------------------------------------------
# SqliteTombstoneAckRepository (ADR-0030)
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def ack_repo(tmp_path):
    db_path = str(tmp_path / "test_tombstone_acks.db")
    repo = SqliteTombstoneAckRepository(db_path)
    await repo.connect()
    yield repo
    await repo.close()


@pytest.mark.asyncio
async def test_record_and_lookup_ack(ack_repo):
    await ack_repo.record_ack("gone.txt", "device-b", "applied")

    acks = await ack_repo.acks_for_path("gone.txt")

    assert set(acks) == {"device-b"}
    assert acks["device-b"].reason == "applied"
    assert acks["device-b"].file_path == "gone.txt"


@pytest.mark.asyncio
async def test_first_acknowledgement_wins(tmp_path):
    """Re-confirmation must not refresh the timestamp (ADR-0030's stable clock)."""
    db_path = str(tmp_path / "first_write_wins.db")
    repo = SqliteTombstoneAckRepository(db_path)
    await repo.connect()
    try:
        await repo.record_ack("gone.txt", "device-b", "applied")
        first = (await repo.acks_for_path("gone.txt"))["device-b"].acked_at

        await asyncio.sleep(0.02)
        await repo.record_ack("gone.txt", "device-b", "already_deleted")

        acks = await repo.acks_for_path("gone.txt")
        assert acks["device-b"].acked_at == first
    finally:
        await repo.close()


@pytest.mark.asyncio
async def test_acks_are_isolated_per_path(ack_repo):
    await ack_repo.record_ack("gone.txt", "device-b", "applied")
    await ack_repo.record_ack("other.txt", "device-c", "already_deleted")

    assert set(await ack_repo.acks_for_path("gone.txt")) == {"device-b"}
    assert set(await ack_repo.acks_for_path("other.txt")) == {"device-c"}
    assert await ack_repo.acks_for_path("never-seen.txt") == {}


@pytest.mark.asyncio
async def test_forget_path_drops_every_ack_for_that_path(ack_repo):
    await ack_repo.record_ack("gone.txt", "device-b", "applied")
    await ack_repo.record_ack("gone.txt", "device-c", "already_deleted")
    await ack_repo.record_ack("kept.txt", "device-b", "applied")

    await ack_repo.forget_path("gone.txt")

    assert await ack_repo.acks_for_path("gone.txt") == {}
    assert set(await ack_repo.acks_for_path("kept.txt")) == {"device-b"}


@pytest.mark.asyncio
async def test_acks_persist_across_reconnect(tmp_path):
    """Acks must survive a daemon restart — they are the durable evidence."""
    db_path = str(tmp_path / "persist.db")
    repo = SqliteTombstoneAckRepository(db_path)
    await repo.connect()
    await repo.record_ack("gone.txt", "device-b", "applied")
    await repo.close()

    reopened = SqliteTombstoneAckRepository(db_path)
    await reopened.connect()
    try:
        acks = await reopened.acks_for_path("gone.txt")
        assert set(acks) == {"device-b"}
        assert acks["device-b"].reason == "applied"
    finally:
        await reopened.close()


@pytest.mark.asyncio
async def test_ack_repository_coexists_with_metadata_repository(tmp_path):
    """Both adapters share one database file (bootstrap wires them that way)."""
    db_path = str(tmp_path / "shared.db")
    metadata = SqliteMetadataRepository(db_path)
    acks = SqliteTombstoneAckRepository(db_path)
    await metadata.connect()
    await acks.connect()
    try:
        await metadata.save_file_metadata(
            FileMetadata("gone.txt", VersionVector({"dev-1": 1}), datetime.now(UTC), True)
        )
        await acks.record_ack("gone.txt", "dev-2", "applied")

        tombstone = await metadata.get_file_metadata("gone.txt")
        assert tombstone is not None and tombstone.is_deleted
        assert set(await acks.acks_for_path("gone.txt")) == {"dev-2"}
    finally:
        await metadata.close()
        await acks.close()


def _record(path, epoch, count=2):
    return FileMetadata(
        path,
        VersionVector({"device": epoch}),
        datetime.now(UTC),
        chunks=[ChunkMetadata(f"{epoch}-{i}", i, 1, i) for i in reversed(range(count))],
    )


async def test_transaction_can_roll_back_replacement_and_delete(repo):
    original = _record("a", 1, 1)
    await repo.save_file_metadata(original)
    await repo.begin_transaction()
    await repo.save_file_metadata(_record("b", 2))
    await repo.delete_file_metadata("a")
    await repo.rollback()
    stored = await repo.get_file_metadata("a")
    assert stored.version_vector == original.version_vector
    assert stored.last_modified == original.last_modified
    assert [c.chunk_id for c in stored.chunks] == ["1-0"]
    assert await repo.get_file_metadata("b") is None


async def test_failed_chunk_write_preserves_original_record(repo):
    original = _record("a", 1, 1)
    await repo.save_file_metadata(original)
    await repo._connection.execute(
        "CREATE TRIGGER fail_chunk BEFORE INSERT ON chunks WHEN NEW.chunk_index = 0 "
        "BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="simulated storage failure"):
        await repo.save_file_metadata(_record("a", 2))
    await repo.save_file_metadata(_record("other", 1, 0))
    stored = await repo.get_file_metadata("a")
    assert stored.version_vector == original.version_vector
    assert stored.last_modified == original.last_modified
    assert [c.chunk_id for c in stored.chunks] == ["1-0"]


async def test_concurrent_writes_leave_one_complete_generation(repo):
    await asyncio.gather(*(repo.save_file_metadata(_record("shared", gen, 3)) for gen in range(8)))
    result = await repo.get_file_metadata("shared")
    gen = result.version_vector.counters["device"]
    assert [chunk.chunk_id for chunk in result.chunks] == [f"{gen}-{i}" for i in range(3)]


async def test_listing_uses_one_select_including_chunkless_files(repo):
    await repo.save_file_metadata(_record("a", 2))
    await repo.save_file_metadata(FileMetadata("gone", VersionVector(), datetime.now(UTC), True))
    statements = []
    await repo._connection.set_trace_callback(statements.append)
    files = {f.file_path: f for f in await repo.list_all_files()}
    assert [c.chunk_id for c in files["a"].chunks] == ["2-0", "2-1"]
    assert files["gone"].is_deleted and not files["gone"].chunks
    assert len([sql for sql in statements if sql.lstrip().upper().startswith("SELECT")]) == 1


async def test_explicit_transaction_is_owned_by_its_task(repo):
    await repo.begin_transaction()
    await repo.save_file_metadata(_record("pending", 1))
    with pytest.raises(RuntimeError, match="different task"):
        await asyncio.create_task(repo.commit())
    await repo.commit()
    assert await asyncio.create_task(repo.get_file_metadata("pending")) is not None
