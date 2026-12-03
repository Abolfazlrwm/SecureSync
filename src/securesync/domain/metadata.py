"""Domain entities and ports for metadata persistence.

This module defines the schema and repository port for storing file metadata,
peer information, and transfer history in a persistent store.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from securesync.domain.chunk import ChunkMetadata
from securesync.domain.conflict import VersionVector


@dataclass(frozen=True, slots=True)
class FileMetadata:
    """Metadata for a synchronized file.

    Attributes:
        file_path: Relative path to the file.
        version_vector: The current version vector for this file.
        last_modified: UTC timestamp of the last modification.
        is_deleted: Whether the file is marked as deleted (tombstone).
        chunks: List of chunk metadata composing the file.
    """

    file_path: str
    version_vector: VersionVector
    last_modified: datetime
    is_deleted: bool = False
    chunks: list[ChunkMetadata] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class TombstoneAck:
    """One peer's (or this device's own) confirmation that it holds no copy.

    ADR-0030. Recorded by the device that *sent* a delete notification
    when the receiver answers ``applied``/``already_deleted``, and by a
    device for itself when it applies (or creates) a tombstone. The
    timestamp is when the first confirmation arrived — later
    re-confirmations (every peer-discovery pass re-propagates
    tombstones) deliberately do not refresh it, so a tombstone's
    eligibility for pruning does not recede into the future just
    because a long-lived swarm keeps re-acknowledging it.
    """

    file_path: str
    peer_id: str
    reason: str
    acked_at: datetime


class TombstoneAckRepository(ABC):
    """Port for recording which peers hold no copy of a deleted file (ADR-0030)."""

    @abstractmethod
    async def record_ack(self, file_path: str, peer_id: str, reason: str) -> None:
        """Record (or keep the first) confirmation that ``peer_id`` holds no copy.

        Idempotent with first-write-wins semantics: a repeat
        confirmation for the same ``(file_path, peer_id)`` keeps the
        original timestamp.
        """
        raise NotImplementedError

    @abstractmethod
    async def acks_for_path(self, file_path: str) -> dict[str, TombstoneAck]:
        """All recorded acknowledgements for one deleted path, keyed by peer id."""
        raise NotImplementedError

    @abstractmethod
    async def forget_path(self, file_path: str) -> None:
        """Drop every acknowledgement recorded for ``file_path``.

        Called when the tombstone itself is pruned, so a later
        deletion of the same path starts with a clean slate.
        """
        raise NotImplementedError


class MetadataRepository(ABC):
    """Port for persisting and querying system metadata."""

    @abstractmethod
    async def save_file_metadata(self, metadata: FileMetadata) -> None:
        """Save or update metadata for a file."""
        raise NotImplementedError

    @abstractmethod
    async def get_file_metadata(self, file_path: str) -> FileMetadata | None:
        """Retrieve metadata for a specific file path."""
        raise NotImplementedError

    @abstractmethod
    async def list_all_files(self) -> list[FileMetadata]:
        """Retrieve metadata for all known files."""
        raise NotImplementedError

    @abstractmethod
    async def delete_file_metadata(self, file_path: str) -> None:
        """Remove metadata for a file (or mark as deleted)."""
        raise NotImplementedError

    @abstractmethod
    async def begin_transaction(self) -> None:
        """Start a new database transaction."""
        raise NotImplementedError

    @abstractmethod
    async def commit(self) -> None:
        """Commit the current transaction."""
        raise NotImplementedError

    @abstractmethod
    async def rollback(self) -> None:
        """Roll back the current transaction."""
        raise NotImplementedError
