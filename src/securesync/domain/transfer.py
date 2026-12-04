"""Domain ports and entities for the Transfer Engine.

Defines how chunks are transferred between peers, isolating the
transport (TCP/TLS) from the sync logic.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Protocol

from securesync.domain.chunk import Chunk
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import Peer


@dataclass(frozen=True, slots=True)
class TransferProgress:
    """Progress report for an ongoing transfer."""

    device_id: str
    file_path: str
    bytes_transferred: int
    total_bytes: int
    is_complete: bool = False


@dataclass(frozen=True, slots=True)
class IncomingPush:
    """One chunk of an unsolicited push, with enough context to reconstruct it.

    The end-to-end verification campaign (ADR-0025) found that a
    pushed chunk's wire payload carried no file identity at all — a
    receiver had no way to know which file an arriving chunk belonged
    to, or when a file's chunks were all in. `relative_path` and
    `total_chunks` (see ADR-0026) close that gap; `chunk` already knows
    its own offset within the file via `chunk.metadata.offset`.

    Attributes:
        relative_path: The file this chunk belongs to, relative to
            both peers' sync roots (never an absolute path — the two
            peers' filesystem layouts can differ; see ADR-0022).
        total_chunks: How many chunks this push attempt declares, so
            the receiver knows when it has seen all of them. For a
            resumable sender (ADR-0032) this is the count of chunks
            actually being sent *in this attempt*, which a retry can
            shrink below the file's full chunk count.
        chunk: The chunk itself.
        version_vector: The sender's version vector for the file, if
            it provided one (`None` for legacy/no-version senders).
        manifest_fingerprint: The sender's fingerprint over the
            complete manifest of the file being pushed (see
            :func:`~securesync.domain.chunk.collection_fingerprint`),
            or ``None`` for legacy senders. Together with
            `push_id` (always sent with it) this lets a receiver
            resume a parked partial transfer instead of discarding
            it (ADR-0032).
        push_id: An identifier of one push attempt — one sender's
            run of chunk sends for this file — or ``None`` for
            legacy senders. A receiver counts arrivals per attempt,
            so a retry after an interruption finalizes on its own
            declared total, not on the union of everything ever
            received.
    """

    relative_path: str
    total_chunks: int
    chunk: Chunk
    version_vector: VersionVector | None = None
    manifest_fingerprint: str | None = None
    push_id: str | None = None


class TransferTransport(ABC):
    """Port for the underlying network transport."""

    @abstractmethod
    async def send_chunk(
        self,
        peer: Peer,
        chunk: Chunk,
        *,
        relative_path: str,
        total_chunks: int,
        version_vector: VersionVector | None = None,
        manifest_fingerprint: str | None = None,
        push_id: str | None = None,
    ) -> None:
        """Send a single chunk to a peer.

        Args:
            peer: The peer to send the chunk to.
            chunk: The chunk to send.
            relative_path: The file this chunk belongs to, relative to
                the sync root (see `IncomingPush` for why this needs
                to travel with the chunk).
            total_chunks: How many chunks this push attempt declares
                (see `IncomingPush.total_chunks`).
            version_vector: This device's version vector for the
                file, if known — see `IncomingPush.version_vector`.
            manifest_fingerprint: Fingerprint of the pushed file's
                complete manifest, or ``None`` for legacy senders —
                see `IncomingPush.manifest_fingerprint` (ADR-0032).
            push_id: This attempt's identifier, or ``None`` for
                legacy senders — see `IncomingPush.push_id` (ADR-0032).
        """
        raise NotImplementedError

    @abstractmethod
    async def request_chunks(self, peer: Peer, chunk_hashes: list[str]) -> AsyncIterator[Chunk]:
        """Request multiple chunks from a peer.

        Implementations must be real async generators (using ``yield``)
        so that callers can iterate the result directly with
        ``async for chunk in transport.request_chunks(...)`` — never a
        coroutine that itself returns an iterator, which would need an
        extra ``await`` before iteration.
        """
        raise NotImplementedError
        yield  # pragma: no cover — unreachable; makes this an async generator function

    @abstractmethod
    async def receive_pushes(self) -> AsyncIterator[IncomingPush]:
        """Yield every unsolicited pushed chunk as it arrives, from any peer.

        Unlike `request_chunks` (which waits for specific hashes a
        caller already knows to expect — used by `pull`, per
        ADR-0022), this drains whatever arrives unconditionally, with
        no prior knowledge of what's coming. It's how a `push`
        (ADR-0023/0024) is received on the other end: see
        `ReceivePushedFilesUseCase` and ADR-0026.

        Implementations must be real async generators, for the same
        reason as `request_chunks` above.
        """
        raise NotImplementedError
        yield  # pragma: no cover — unreachable; makes this an async generator function


class TransferSession(ABC):
    """Port representing an active communication session with a peer."""

    @property
    @abstractmethod
    def peer(self) -> Peer:
        """The peer this session is with."""
        raise NotImplementedError

    @abstractmethod
    async def close(self) -> None:
        """Close the session."""
        raise NotImplementedError


class ChunkSender(Protocol):
    """Abstraction for sending chunks."""

    async def send(self, chunk: Chunk) -> None:
        """Send a chunk."""
        ...


class ChunkReceiver(Protocol):
    """Abstraction for receiving chunks."""

    async def receive(self) -> AsyncIterator[Chunk]:
        """Receive chunks."""
        ...


@dataclass(frozen=True, slots=True)
class ParkedPartial:
    """One parked partial transfer, as the resume feature records it (ADR-0032).

    The push receiver's assembly state for a file whose push was
    interrupted: which chunks of which layout it already holds, where
    the half-assembled bytes live, and the destination fingerprint the
    finalize-time guard compares against. Persisted by an
    infrastructure registry so the state survives exactly the kind of
    interruption it exists to recover from; served (fingerprint and
    indices only) to the file's sender through the manifest exchange
    so a retry can skip chunks already delivered.

    Attributes:
        relative_path: The file being assembled, relative to the sync
            root — the key this record is stored under.
        fingerprint: The manifest fingerprint the interrupted push
            declared (see
            :func:`~securesync.domain.chunk.collection_fingerprint`).
            An arriving push with a different fingerprint describes a
            different file layout and must not resume this partial.
        partial_path: Absolute path of the temporary file the bytes
            are accumulating in.
        partial_size: The temporary file's size when last persisted —
            the restore-time integrity check (a file that vanished or
            was truncated underneath us is discarded, not resumed).
        indices: Chunk indices received and hash-verified so far, in
            ascending order.
        version_counters: The merged version vector counters of every
            chunk that arrived, or ``None`` when the sender sent no
            version vectors.
        dest_mtime_ns: The destination file's ``st_mtime_ns`` when the
            partial was seeded, or ``None`` if it did not exist. The
            finalize-time guard compares against this: a destination
            that changed mid-transfer (a concurrent pull, a local
            edit) refuses the commit instead of interleaving two
            versions' bytes.
        dest_size: The destination file's size when the partial was
            seeded; meaningless when ``dest_mtime_ns`` is ``None``.
        updated_at: Wall-clock seconds of the last accepted chunk —
            what the retention sweep ages out on.
        layout_assembled: Whether the partial is being assembled under
            an announced layout (ADR-0034). Layout-mode partials hold
            bytes at the *sender's* offsets, which is only meaningful
            together with the stored layout; a restored record with
            this flag whose layout has expired must be discarded, not
            resumed (committing it legacy-style would place held
            content at stale offsets). ``False`` — and the absence of
            the flag in records written before ADR-0034 — means the
            pre-0034 seed-and-overwrite assembly, which resumes
            unchanged.
    """

    relative_path: str
    fingerprint: str
    partial_path: str
    partial_size: int
    indices: tuple[int, ...]
    version_counters: dict[str, int] | None
    dest_mtime_ns: int | None
    dest_size: int | None
    updated_at: float
    layout_assembled: bool = False
