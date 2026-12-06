"""SQLite implementation of the MetadataRepository port."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import aiosqlite
import structlog

from securesync.domain.chunk import ChunkHash, ChunkMetadata
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import (
    FileMetadata,
    MetadataRepository,
    TombstoneAck,
    TombstoneAckRepository,
)

logger = structlog.get_logger()


_FILE_ROWS = """SELECT f.file_path, f.version_vector, f.last_modified, f.is_deleted,
                       c.chunk_id, c.chunk_index, c.size, c.offset, c.hash_algo, c.hash_value
                FROM files AS f LEFT JOIN chunks AS c ON c.file_path = f.file_path"""


class SqliteMetadataRepository(MetadataRepository):
    """A production-grade SQLite backend for metadata persistence."""

    def __init__(self, database_path: str) -> None:
        self._lock = asyncio.Lock()
        self._owner: asyncio.Task[object] | None = None
        self._database_path = database_path
        self._connection: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        """Establish connection and initialize schema."""
        self._connection = await aiosqlite.connect(self._database_path)
        await self._connection.execute("PRAGMA foreign_keys = ON")
        await self._init_db()

    async def _init_db(self) -> None:
        """Initialize the database schema."""
        assert self._connection is not None
        await self._connection.execute("""
            CREATE TABLE IF NOT EXISTS files (
                file_path TEXT PRIMARY KEY,
                version_vector TEXT NOT NULL,
                last_modified TIMESTAMP NOT NULL,
                is_deleted BOOLEAN NOT NULL DEFAULT 0
            )
            """)
        await self._connection.execute("""
            CREATE TABLE IF NOT EXISTS chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                chunk_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                size INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                hash_algo TEXT,
                hash_value TEXT,
                FOREIGN KEY (file_path) REFERENCES files (file_path) ON DELETE CASCADE
            )
            """)
        await self._connection.execute(
            "CREATE INDEX IF NOT EXISTS chunks_by_file_index ON chunks(file_path, chunk_index)"
        )
        await self._connection.commit()

    def _connection_for_task(self) -> aiosqlite.Connection:
        if self._owner is not None and self._owner is not asyncio.current_task():
            raise RuntimeError("Metadata transaction belongs to a different task")
        if self._connection is None:
            raise RuntimeError("Metadata repository is not connected")
        return self._connection

    @asynccontextmanager
    async def _write(self) -> AsyncIterator[aiosqlite.Connection]:
        # aiosqlite serializes statements, not whole changes. A savepoint also
        # keeps a failed file replacement atomic inside an outer transaction.
        async with self._lock:
            connection = self._connection_for_task()
            await connection.execute("SAVEPOINT file_write")
            try:
                yield connection
            except BaseException:
                await connection.execute("ROLLBACK TO file_write")
                await connection.execute("RELEASE file_write")
                raise
            else:
                await connection.execute("RELEASE file_write")

    async def save_file_metadata(self, metadata: FileMetadata) -> None:
        """Replace one file and all of its chunks as a single change."""
        async with self._write() as connection:
            await connection.execute(
                """INSERT INTO files (file_path, version_vector, last_modified, is_deleted)
                   VALUES (?, ?, ?, ?) ON CONFLICT(file_path) DO UPDATE SET
                   version_vector=excluded.version_vector, last_modified=excluded.last_modified,
                   is_deleted=excluded.is_deleted""",
                (
                    metadata.file_path,
                    json.dumps(metadata.version_vector.counters),
                    metadata.last_modified.isoformat(),
                    metadata.is_deleted,
                ),
            )
            await connection.execute(
                "DELETE FROM chunks WHERE file_path = ?", (metadata.file_path,)
            )
            if metadata.chunks:
                await connection.executemany(
                    """INSERT INTO chunks
                       (file_path, chunk_id, chunk_index, size, offset, hash_algo, hash_value)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        (
                            metadata.file_path,
                            c.chunk_id,
                            c.index,
                            c.size,
                            c.offset,
                            c.chunk_hash.algorithm if c.chunk_hash else None,
                            c.chunk_hash.digest if c.chunk_hash else None,
                        )
                        for c in metadata.chunks
                    ),
                )

    async def _read_files(self, path: str | None = None) -> list[FileMetadata]:
        query = _FILE_ROWS + (" WHERE f.file_path = ?" if path is not None else "")
        query += " ORDER BY f.file_path, c.chunk_index"
        files: list[FileMetadata] = []
        async with self._lock:
            connection = self._connection_for_task()
            async with connection.execute(query, (path,) if path is not None else ()) as cursor:
                async for (
                    name,
                    vector,
                    modified,
                    deleted,
                    cid,
                    idx,
                    size,
                    off,
                    algo,
                    digest,
                ) in cursor:
                    if not files or files[-1].file_path != name:
                        files.append(
                            FileMetadata(
                                name,
                                VersionVector(json.loads(vector)),
                                datetime.fromisoformat(modified),
                                bool(deleted),
                            )
                        )
                    if cid is not None:
                        chunk_hash = ChunkHash(algo, digest) if algo and digest else None
                        files[-1].chunks.append(ChunkMetadata(cid, idx, size, off, chunk_hash))
        return files

    async def get_file_metadata(self, file_path: str) -> FileMetadata | None:
        """Read the file and ordered chunks from one SQLite snapshot."""
        files = await self._read_files(file_path)
        return files[0] if files else None

    async def list_all_files(self) -> list[FileMetadata]:
        """Read all files, including chunkless tombstones, in one query."""
        return await self._read_files()

    async def delete_file_metadata(self, file_path: str) -> None:
        async with self._write() as connection:
            await connection.execute("DELETE FROM files WHERE file_path = ?", (file_path,))

    async def begin_transaction(self) -> None:
        """Begin an explicit transaction owned by the calling asyncio task."""
        async with self._lock:
            await self._connection_for_task().execute("BEGIN")
            self._owner = asyncio.current_task()

    async def commit(self) -> None:
        async with self._lock:
            await self._connection_for_task().commit()
            self._owner = None

    async def rollback(self) -> None:
        async with self._lock:
            await self._connection_for_task().rollback()
            self._owner = None

    async def close(self) -> None:
        """Close the database connection."""
        if self._connection:
            await self._connection.close()
            self._connection = None
            self._owner = None


class SqliteTombstoneAckRepository(TombstoneAckRepository):
    """SQLite backend for per-peer tombstone acknowledgements (ADR-0030).

    Kept beside the metadata store (same database file) because the two
    answer one question together: "may this tombstone be pruned?".
    Acks are tiny (path, peer, reason, timestamp) and far fewer than
    files, so a separate table costs nothing and keeps the schema
    migration additive — existing databases gain the table on the next
    connect, nothing else changes.

    Writes use first-write-wins: the timestamp of the *first*
    confirmation for a ``(file_path, peer_id)`` pair survives, because
    tombstone propagation re-runs on every peer discovery and a
    re-confirmation must not push the tombstone's prune date into the
    future forever.
    """

    def __init__(self, database_path: str) -> None:
        self._database_path = database_path
        self._connection: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        """Establish connection and initialize schema."""
        self._connection = await aiosqlite.connect(self._database_path)
        await self._init_db()

    async def _init_db(self) -> None:
        """Initialize the database schema."""
        assert self._connection is not None
        await self._connection.execute("""
            CREATE TABLE IF NOT EXISTS tombstone_acks (
                file_path TEXT NOT NULL,
                peer_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                acked_at TIMESTAMP NOT NULL,
                PRIMARY KEY (file_path, peer_id)
            )
            """)
        await self._connection.commit()

    async def record_ack(self, file_path: str, peer_id: str, reason: str) -> None:
        """See :meth:`TombstoneAckRepository.record_ack`."""
        assert self._connection is not None
        await self._connection.execute(
            """
            INSERT OR IGNORE INTO tombstone_acks (file_path, peer_id, reason, acked_at)
            VALUES (?, ?, ?, ?)
            """,
            (file_path, peer_id, reason, datetime.now(UTC).isoformat()),
        )
        await self._connection.commit()

    async def acks_for_path(self, file_path: str) -> dict[str, TombstoneAck]:
        """See :meth:`TombstoneAckRepository.acks_for_path`."""
        assert self._connection is not None
        acks: dict[str, TombstoneAck] = {}
        async with self._connection.execute(
            "SELECT peer_id, reason, acked_at FROM tombstone_acks WHERE file_path = ?",
            (file_path,),
        ) as cursor:
            async for peer_id, reason, acked_at in cursor:
                acks[peer_id] = TombstoneAck(
                    file_path=file_path,
                    peer_id=peer_id,
                    reason=reason,
                    acked_at=datetime.fromisoformat(acked_at),
                )
        return acks

    async def forget_path(self, file_path: str) -> None:
        """See :meth:`TombstoneAckRepository.forget_path`."""
        assert self._connection is not None
        await self._connection.execute(
            "DELETE FROM tombstone_acks WHERE file_path = ?", (file_path,)
        )
        await self._connection.commit()

    async def close(self) -> None:
        """Close the database connection."""
        if self._connection:
            await self._connection.close()
            self._connection = None
