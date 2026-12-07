"""Test doubles shared across the test suite.

Per CONTRIBUTING.md, every port added to ``domain/`` needs at least one
fake adapter in ``tests/`` so application-layer code can be exercised
without any real I/O. ``FakeFileWatcher`` is that fake for
``domain.watcher.FileWatcher``; ``CollectingObserver`` and
``FailingObserver`` are test doubles for
``domain.watcher.FileSystemEventObserver``. ``FakeChunkReader``,
``FakeChunkHasher``, ``FakeChunkWriter``, and ``FakeChunkRepository``
are the equivalents for the ``domain.chunking`` ports.
``FakeIdentityProvider`` and ``FakeTrustedPeerRepository`` are the
equivalents for ``domain.identity``'s ports.
``FakeManifestExchangeTransport`` and ``FakeTransferTransport`` are the
equivalents for the ``domain.transfer`` and ``domain.manifest_exchange`` ports.
``FakeTombstoneAckRepository`` is the equivalent for the
``domain.metadata`` tombstone-acknowledgement port (ADR-0030).
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from securesync.domain.chunk import Chunk, ChunkAlgorithm, ChunkCollection, ChunkHash
from securesync.domain.chunking import (
    ChunkHasher,
    ChunkingStrategy,
    ChunkReader,
    ChunkRepository,
    ChunkWriter,
)
from securesync.domain.conflict import VersionVector
from securesync.domain.events import FileSystemEvent
from securesync.domain.identity import IdentityKeyPair, IdentityProvider, TrustedPeerRepository
from securesync.domain.manifest_exchange import (
    AnnouncedLayout,
    AnnouncedLayoutStore,
    DeleteAcknowledgement,
    ManifestExchangeTransport,
    ManifestWithVersion,
    PartialInventory,
)
from securesync.domain.metadata import (
    FileMetadata,
    MetadataRepository,
    TombstoneAck,
    TombstoneAckRepository,
)
from securesync.domain.networking import Peer
from securesync.domain.transfer import IncomingPush, TransferTransport
from securesync.domain.watcher import FileSystemEventObserver, FileWatcher


class FakeFileWatcher(FileWatcher):
    """In-memory fake ``FileWatcher`` for testing application-layer code.

    Records every call made to it and lets a test optionally force
    ``start``/``stop`` to raise, without touching a real filesystem or
    thread.
    """

    def __init__(self) -> None:
        """Initialize the fake with no observers and a stopped state."""
        self.start_calls = 0
        self.stop_calls = 0
        self._observers: list[FileSystemEventObserver] = []
        self._running = False
        self.raise_on_start: Exception | None = None
        self.raise_on_stop: Exception | None = None

    async def start(self) -> None:
        """Record the call and flip to running, unless configured to fail."""
        self.start_calls += 1
        if self.raise_on_start is not None:
            raise self.raise_on_start
        self._running = True

    async def stop(self) -> None:
        """Record the call and flip to stopped, unless configured to fail."""
        self.stop_calls += 1
        if self.raise_on_stop is not None:
            raise self.raise_on_stop
        self._running = False

    def subscribe(self, observer: FileSystemEventObserver) -> None:
        """Register ``observer``, mirroring the real port's contract."""
        if observer not in self._observers:
            self._observers.append(observer)

    def unsubscribe(self, observer: FileSystemEventObserver) -> None:
        """Remove ``observer``, mirroring the real port's contract."""
        if observer in self._observers:
            self._observers.remove(observer)

    @property
    def is_running(self) -> bool:
        """Whether ``start`` has been called without a matching ``stop``."""
        return self._running

    @property
    def observers(self) -> list[FileSystemEventObserver]:
        """A snapshot of currently-subscribed observers."""
        return list(self._observers)

    async def emit(self, event: FileSystemEvent) -> None:
        """Test helper: notify every subscribed observer of ``event``.

        Args:
            event: The event to deliver to all subscribed observers.
        """
        for observer in list(self._observers):
            await observer.on_file_event(event)


class CollectingObserver:
    """Observer test double that records every event it receives."""

    def __init__(self) -> None:
        """Initialize with an empty event log."""
        self.events: list[FileSystemEvent] = []
        self._queue: asyncio.Queue[FileSystemEvent] = asyncio.Queue()

    async def on_file_event(self, event: FileSystemEvent) -> None:
        """Append ``event`` to the log and wake any waiter."""
        self.events.append(event)
        await self._queue.put(event)

    async def wait_for(self, count: int, timeout_seconds: float = 5.0) -> list[FileSystemEvent]:
        """Block until at least ``count`` events have been collected.

        A single real filesystem operation often produces more than one
        raw notification (e.g. a file write also touches the parent
        directory's mtime), so prefer :meth:`wait_until` with a specific
        predicate when a test cares about *which* events arrived, not
        just how many.

        Args:
            count: The number of events to wait for.
            timeout_seconds: Maximum time, in seconds, to wait.

        Returns:
            A snapshot of the collected events once ``count`` is reached.
        Raises:
            TimeoutError: If ``count`` events aren't collected in time.
        """
        return await self.wait_until(
            lambda events: len(events) >= count, timeout_seconds=timeout_seconds
        )

    async def wait_until(
        self,
        predicate: Callable[[list[FileSystemEvent]], bool],
        timeout_seconds: float = 5.0,
    ) -> list[FileSystemEvent]:
        """Block until the collected events satisfy ``predicate``.

        Args:
            predicate: Called with a snapshot of collected events after
                every new arrival; should return ``True`` once the
                awaited condition is met.
            timeout_seconds: Maximum time, in seconds, to wait.

        Returns:
            A snapshot of the collected events once ``predicate`` holds.
        Raises:
            TimeoutError: If the predicate never becomes true in time.
        """

        async def _wait_until_true() -> None:
            while not predicate(self.events):
                await self._queue.get()

        await asyncio.wait_for(_wait_until_true(), timeout=timeout_seconds)
        return list(self.events)


class FailingObserver:
    """Observer test double that always raises, to test error isolation."""

    def __init__(self) -> None:
        """Initialize with a zeroed call counter."""
        self.call_count = 0

    async def on_file_event(self, event: FileSystemEvent) -> None:
        """Increment the call counter, then always raise.

        Args:
            event: The event delivered by the watcher (unused).
        Raises:
            RuntimeError: Always, to simulate a buggy observer.
        """
        self.call_count += 1
        raise RuntimeError("simulated observer failure")


class FakeChunkReader(ChunkReader):
    """In-memory fake ``ChunkReader`` — yields a pre-configured chunk sequence.

    Records every ``(path, strategy)`` pair it was called with, so a
    test can assert the use case passed along the right arguments
    without touching a real file.
    """

    def __init__(self, chunks: list[Chunk] | None = None) -> None:
        """Initialize the fake.

        Args:
            chunks: The chunks ``read_chunks`` yields, in order. Empty
                by default (simulates an empty file).
        """
        self._chunks = chunks or []
        self.calls: list[tuple[Path, ChunkingStrategy]] = []
        self.raise_on_read: Exception | None = None

    def read_chunks(self, path: Path, strategy: ChunkingStrategy) -> Iterator[Chunk]:
        """Record the call, then yield the configured chunks or raise."""
        self.calls.append((path, strategy))
        if self.raise_on_read is not None:
            raise self.raise_on_read
        yield from self._chunks


class FakeChunkHasher(ChunkHasher):
    """In-memory fake ``ChunkHasher`` — hashes via a configurable function.

    Defaults to real SHA-256 (via
    :class:`~securesync.infrastructure.chunking.sha256_hash_provider.SHA256HashProvider`-
    compatible output) so fake-hashed chunks stay verifiable, but a
    test can swap in ``hash_fn`` to force a specific digest.
    """

    def __init__(self, hash_fn: Callable[[bytes | memoryview], ChunkHash] | None = None) -> None:
        """Initialize the fake.

        Args:
            hash_fn: Called with each chunk's data to produce its
                ``ChunkHash``. Defaults to real SHA-256 hashing.
        """
        self._hash_fn = hash_fn or _default_hash
        self.calls: list[bytes] = []

    def hash(self, data: bytes | memoryview) -> ChunkHash:
        """Record the call, then delegate to the configured hash function."""
        self.calls.append(bytes(data))
        return self._hash_fn(data)


def _default_hash(data: bytes | memoryview) -> ChunkHash:
    """Real SHA-256, used as ``FakeChunkHasher``'s default behavior."""

    return ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest=hashlib.sha256(data).hexdigest())


class FakeChunkWriter(ChunkWriter):
    """In-memory fake ``ChunkWriter`` — records writes instead of touching disk."""

    def __init__(self) -> None:
        """Initialize with no recorded writes."""
        self.written: dict[Path, Chunk] = {}
        self.raise_on_write: Exception | None = None

    def write_chunk(self, destination: Path, chunk: Chunk) -> None:
        """Record the write, unless configured to fail.

        Args:
            destination: Where to write the chunk's bytes.
            chunk: The chunk to persist.
        Raises:
            raise_on_write: If configured to fail.
        """
        if self.raise_on_write is not None:
            raise self.raise_on_write
        self.written[destination] = chunk


class FakeChunkRepository(ChunkRepository):
    """In-memory fake ``ChunkRepository`` — a dict keyed by source path."""

    def __init__(self) -> None:
        """Initialize with an empty store."""
        self._store: dict[Path, ChunkCollection] = {}
        self.save_calls = 0
        self.load_calls = 0
        self.discarded: list[Path] = []

    def save(self, collection: ChunkCollection) -> None:
        """Record the collection, keyed by its source path."""
        self.save_calls += 1
        self._store[collection.source_path] = collection

    def load(self, source_path: Path) -> ChunkCollection | None:
        """Return the previously saved collection, if any."""
        self.load_calls += 1
        return self._store.get(source_path)

    def discard(self, source_path: Path) -> None:
        """Remove the collection, if any; record the call for assertions."""
        self.discarded.append(source_path)
        self._store.pop(source_path, None)


class FakeIdentityProvider(IdentityProvider):
    """In-memory fake ``IdentityProvider`` — no real Ed25519, no disk I/O.

    Uses the same bytes for both "private" and "public" key (there's
    no real asymmetric cryptography here), so ``sign``/``verify`` can
    be simple deterministic string matching instead of needing a real
    keypair relationship.
    """

    def __init__(self, identity: IdentityKeyPair | None = None) -> None:
        """Initialize with a fixed or default fake identity."""
        self._identity = identity or IdentityKeyPair(
            private_key=b"fake-key", public_key=b"fake-key"
        )

    def load_or_create(self) -> IdentityKeyPair:
        """Return the fixed fake identity."""
        return self._identity

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Return a deterministic marker combining the key and message."""
        return private_key + b":" + message

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify the marker was produced by the same key bytes."""
        return signature == public_key + b":" + message


class FakeTrustedPeerRepository(TrustedPeerRepository):
    """In-memory fake ``TrustedPeerRepository`` — a dict keyed by device ID."""

    def __init__(self) -> None:
        """Initialize with an empty trust store."""
        self._store: dict[str, bytes] = {}

    async def get_trusted_key(self, device_id: str) -> bytes | None:
        """Return the pinned key for ``device_id``, if any."""
        return self._store.get(device_id)

    async def trust(self, device_id: str, public_key: bytes) -> None:
        """Pin ``public_key`` as trusted for ``device_id``."""
        self._store[device_id] = public_key


class FakeMetadataRepository(MetadataRepository):
    """In-memory fake ``MetadataRepository`` — a dict keyed by file path.

    ``saved`` keeps every ``FileMetadata`` ever written, in order, so a
    test can assert *whether* a save happened (e.g. that a rejected
    push never recorded metadata for the file it tried to create)
    without reaching into private state.
    """

    def __init__(self) -> None:
        """Initialize with an empty store."""
        self._store: dict[str, FileMetadata] = {}
        self.saved: list[FileMetadata] = []

    async def save_file_metadata(self, metadata: FileMetadata) -> None:
        """Record ``metadata``, keyed by its ``file_path``."""
        self._store[metadata.file_path] = metadata
        self.saved.append(metadata)

    async def get_file_metadata(self, file_path: str) -> FileMetadata | None:
        """Return the metadata for ``file_path``, if any."""
        return self._store.get(file_path)

    async def list_all_files(self) -> list[FileMetadata]:
        """Return every recorded ``FileMetadata``."""
        return list(self._store.values())

    async def delete_file_metadata(self, file_path: str) -> None:
        """Forget ``file_path``."""
        self._store.pop(file_path, None)

    async def begin_transaction(self) -> None:
        """No-op: this fake has nothing to transact over."""

    async def commit(self) -> None:
        """No-op: this fake has nothing to transact over."""

    async def rollback(self) -> None:
        """No-op: this fake has nothing to transact over."""


class FakeTombstoneAckRepository(TombstoneAckRepository):
    """In-memory fake ``TombstoneAckRepository`` — dicts keyed by path.

    Mirrors the SQLite adapter's first-write-wins semantics: the first
    acknowledgement for a ``(file_path, peer_id)`` pair wins, later
    ones are ignored. ``forgotten`` records every path passed to
    ``forget_path``, so a test can assert the cleanup that must
    accompany a pruned tombstone, and ``recorded`` keeps every
    ``record_ack`` call in order so tests can assert *whether* an ack
    was recorded (e.g. that a refused deletion never produces one).
    """

    def __init__(self) -> None:
        """Initialize with an empty store."""
        self._acks: dict[str, dict[str, TombstoneAck]] = {}
        self.forgotten: list[str] = []
        self.recorded: list[tuple[str, str, str]] = []

    async def record_ack(self, file_path: str, peer_id: str, reason: str) -> None:
        """Record the first ack for ``(file_path, peer_id)``; ignore repeats."""
        self.recorded.append((file_path, peer_id, reason))
        peers = self._acks.setdefault(file_path, {})
        if peer_id not in peers:
            peers[peer_id] = TombstoneAck(
                file_path=file_path,
                peer_id=peer_id,
                reason=reason,
                acked_at=datetime.now(UTC),
            )

    async def acks_for_path(self, file_path: str) -> dict[str, TombstoneAck]:
        """Return the acks recorded for ``file_path``, keyed by peer id."""
        return dict(self._acks.get(file_path, {}))

    def seed(self, file_path: str, peer_id: str, reason: str, acked_at: datetime) -> None:
        """Insert an ack with an explicit timestamp (tests control the clock)."""
        self._acks.setdefault(file_path, {})[peer_id] = TombstoneAck(
            file_path=file_path,
            peer_id=peer_id,
            reason=reason,
            acked_at=acked_at,
        )

    async def forget_path(self, file_path: str) -> None:
        """Drop every ack for ``file_path`` and remember that it happened."""
        self._acks.pop(file_path, None)
        self.forgotten.append(file_path)


class FakeAnnouncedLayoutStore(AnnouncedLayoutStore):
    """In-memory fake ``AnnouncedLayoutStore`` — records everything for assertions.

    Behaves like :class:`InMemoryAnnouncedLayoutStore` without expiry:
    tests control retention explicitly, so an entry stays until a test
    clears it. ``recorded``/``cleared`` log the calls for assertions.
    """

    def __init__(self) -> None:
        """Initialize empty."""
        self._layouts: dict[tuple[str, str], AnnouncedLayout] = {}
        self.recorded: list[tuple[str, AnnouncedLayout]] = []
        self.cleared: list[tuple[str, str]] = []

    def record(self, relative_path: str, layout: AnnouncedLayout) -> bool:
        """Store the layout and remember the call."""
        self._layouts[(relative_path, layout.fingerprint)] = layout
        self.recorded.append((relative_path, layout))
        return True

    def lookup(self, relative_path: str, fingerprint: str) -> AnnouncedLayout | None:
        """Return the stored layout, or ``None`` when nothing matches."""
        return self._layouts.get((relative_path, fingerprint))

    def clear(self, relative_path: str, fingerprint: str) -> None:
        """Drop the matching entry and remember the call."""
        self._layouts.pop((relative_path, fingerprint), None)
        self.cleared.append((relative_path, fingerprint))

    def expire(self) -> None:
        """No-op: fakes don't age state behind tests' backs."""


class FakeManifestExchangeTransport(ManifestExchangeTransport):
    """In-memory fake ``ManifestExchangeTransport`` — no sockets, no encryption.

    Seed it with ``manifests[(device_id, relative_path)] = collection``
    to control what a ``peer`` appears to have, and
    ``versions[(device_id, relative_path)] = version`` to control
    the version vector, and
    ``chunks[(device_id, relative_path)] = [chunk, ...]`` to control
    what ``request_chunks`` can actually hand back.

    ``acknowledge_layouts`` decides how the fake answers ADR-0034
    layout announcements: ``True`` (default — a current-release peer)
    records every announcement in ``announced_layouts`` and answers
    ``layout_acknowledged=True``; ``False`` (a pre-0034 peer) ignores
    announcements and never acknowledges, which drives the sender's
    conservative-fallback tests.
    """

    def __init__(self, *, acknowledge_layouts: bool = True) -> None:
        """Initialize with empty manifest and chunk maps."""
        self.manifests: dict[tuple[str, str], ChunkCollection] = {}
        self.versions: dict[tuple[str, str], VersionVector] = {}
        #: ADR-0032: parked partials a peer reports alongside a manifest.
        self.partials: dict[tuple[str, str], PartialInventory] = {}
        self.chunks: dict[tuple[str, str], list[Chunk]] = {}
        self.delete_calls: list[tuple[str, str, VersionVector]] = []
        self.delete_acks: dict[str, tuple[bool, str]] = {}
        #: ADR-0034: whether this fake behaves like a peer that
        #: understands layout announcements.
        self.acknowledge_layouts = acknowledge_layouts
        #: ADR-0034: announcements this peer accepted, keyed like
        #: ``manifests``; every announcement is recorded here even when
        #: unacknowledged, so tests can assert on what was sent.
        self.announced: list[tuple[str, AnnouncedLayout]] = []
        self._layout_store = FakeAnnouncedLayoutStore()

    async def request_manifest(
        self,
        peer: Peer,
        relative_path: str,
        *,
        announced_layout: AnnouncedLayout | None = None,
    ) -> ManifestWithVersion | None:
        """Return the seeded manifest for ``(peer.device_id, relative_path)``, if any."""
        if announced_layout is not None:
            self.announced.append((relative_path, announced_layout))
        acknowledged = False
        if announced_layout is not None and self.acknowledge_layouts:
            self._layout_store.record(relative_path, announced_layout)
            acknowledged = True
        collection = self.manifests.get((peer.device_id, relative_path))
        partial = self.partials.get((peer.device_id, relative_path))
        if collection is None and partial is None and not acknowledged:
            return None
        version = self.versions.get((peer.device_id, relative_path))
        # A partial without a committed manifest is the interrupted
        # first push: the peer has no manifest yet but holds parked
        # progress (ADR-0032). Synthesize the empty collection the real
        # transport serves in that case.
        committed = collection is not None
        if collection is None:
            collection = ChunkCollection(
                source_path=Path(relative_path), chunk_size=1, total_size=0, chunks=()
            )
        return ManifestWithVersion(
            collection=collection,
            version=version,
            partial=partial,
            layout_acknowledged=acknowledged,
            committed=committed,
            empty_push_accepted=bool(
                acknowledged and announced_layout and not announced_layout.collection.chunks
            ),
        )

    async def notify_delete(
        self, peer: Peer, relative_path: str, tombstone_vector: VersionVector
    ) -> DeleteAcknowledgement:
        """Record the call; answer with the seeded ack (default: applied)."""
        self.delete_calls.append((peer.device_id, relative_path, tombstone_vector))
        deleted, reason = self.delete_acks.get(peer.device_id, (True, "applied"))
        return DeleteAcknowledgement(deleted=deleted, reason=reason)

    async def request_chunks(
        self, peer: Peer, relative_path: str, chunk_hashes: list[str]
    ) -> AsyncIterator[Chunk]:
        """Yield the seeded chunks for ``(peer.device_id, relative_path)``.

        Only chunks whose hash is in ``chunk_hashes`` are yielded.
        """
        for chunk in self.chunks.get((peer.device_id, relative_path), []):
            chunk_hash = chunk.metadata.chunk_hash
            if chunk_hash is not None and chunk_hash.digest in chunk_hashes:
                yield chunk


class FakeTransferTransport(TransferTransport):
    """In-memory fake ``TransferTransport`` — no sockets, no encryption.

    ``sent`` records every ``send_chunk`` call as ``(peer.device_id, chunk)``
    for assertions. Seed ``inbox[device_id]`` with chunks for
    ``request_chunks`` to yield back (matching by hash). Seed
    ``pushes`` with ``IncomingPush`` items for ``receive_pushes`` to
    yield.
    """

    def __init__(self) -> None:
        """Initialize with no recorded sends and an empty inbox."""
        self.sent: list[tuple[str, Chunk, str, int]] = []
        #: ADR-0032 resume keys of the most recent send, so tests can
        #: assert a resumable push declares its fingerprint and attempt.
        self.last_resume_keys: dict[str, str | None] = {}
        self.inbox: dict[str, list[Chunk]] = {}
        self.pushes: list[IncomingPush] = []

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
        """Record the send for later assertions."""
        self.sent.append((peer.device_id, chunk, relative_path, total_chunks))
        self.last_resume_keys = {
            "manifest_fingerprint": manifest_fingerprint,
            "push_id": push_id,
        }

    async def request_chunks(self, peer: Peer, chunk_hashes: list[str]) -> AsyncIterator[Chunk]:
        """Yield chunks from ``inbox[peer.device_id]`` matching ``chunk_hashes``."""
        for chunk in self.inbox.get(peer.device_id, []):
            chunk_hash = chunk.metadata.chunk_hash
            if chunk_hash is not None and chunk_hash.digest in chunk_hashes:
                yield chunk

    async def receive_pushes(self) -> AsyncIterator[IncomingPush]:
        """Yield every ``IncomingPush`` seeded in ``self.pushes``."""
        for push in self.pushes:
            yield push
