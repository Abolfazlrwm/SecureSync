"""Unit tests for ReceivePushedFilesUseCase's assembly lifecycle.

Covers the guarantees that make a push safe to accept from an untrusted
peer: a file appears only when complete, an interrupted transfer never
corrupts what is already on disk, and abandoned temporary files are
cleaned up rather than accumulating.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

from securesync.application.use_cases.receive_pushed_files import (
    PushLimits,
    ReceivePushedFilesUseCase,
    _PendingFile,
)
from securesync.domain.chunk import Chunk, ChunkAlgorithm, ChunkHash, ChunkMetadata
from securesync.domain.conflict import VersionVector
from securesync.domain.metadata import FileMetadata
from securesync.domain.transfer import IncomingPush, ParkedPartial
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.partial_transfer_registry import PartialTransferRegistry
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from tests.doubles import FakeMetadataRepository, FakeTransferTransport

_DEVICE_ID = "receiver"


class _OpenEndedTransport(FakeTransferTransport):
    """A transport whose push stream stays open, so `run_forever` keeps running.

    `FakeTransferTransport` exhausts a fixed list and returns, which
    ends `run_forever` — fine for most tests, but useless for observing
    a receiver that is still mid-transfer.
    """

    def __init__(self) -> None:
        super().__init__()
        self.queue: asyncio.Queue[IncomingPush] = asyncio.Queue()

    async def receive_pushes(self) -> AsyncIterator[IncomingPush]:
        while True:
            yield await self.queue.get()


def _chunk(data: bytes, *, index: int = 0, offset: int = 0) -> Chunk:
    return Chunk(
        metadata=ChunkMetadata(
            chunk_id=f"chunk-{index}",
            index=index,
            size=len(data),
            offset=offset,
            chunk_hash=ChunkHash(
                algorithm=ChunkAlgorithm.SHA256, digest=hashlib.sha256(data).hexdigest()
            ),
        ),
        data=data,
    )


def _push(
    relative_path: str,
    chunk: Chunk,
    *,
    total_chunks: int,
    version_vector: VersionVector | None = None,
    fingerprint: str | None = None,
    push_id: str | None = None,
) -> IncomingPush:
    return IncomingPush(
        relative_path=relative_path,
        total_chunks=total_chunks,
        chunk=chunk,
        version_vector=version_vector,
        manifest_fingerprint=fingerprint,
        push_id=push_id,
    )


def _receiver(
    sync_root: Path,
    transport: FakeTransferTransport,
    *,
    limits: PushLimits | None = None,
    partial_registry: PartialTransferRegistry | None = None,
) -> tuple[ReceivePushedFilesUseCase, FakeMetadataRepository]:
    metadata = FakeMetadataRepository()
    use_case = ReceivePushedFilesUseCase(
        transport=transport,
        sync_root=sync_root,
        file_reconstructor=LocalFileReconstructor(),
        metadata_repo=metadata,
        own_device_id=_DEVICE_ID,
        hasher=SHA256HashProvider(),
        limits=limits,
        partial_registry=partial_registry,
    )
    return use_case, metadata


def _partials(sync_root: Path) -> list[Path]:
    return list(sync_root.rglob("*.part"))


class TestAtomicCommit:
    async def test_completed_push_appears_whole(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.extend(
            [
                _push("notes.txt", _chunk(b"AAAA", index=0, offset=0), total_chunks=2),
                _push("notes.txt", _chunk(b"BBBB", index=1, offset=4), total_chunks=2),
            ]
        )
        use_case, metadata = _receiver(sync_root, transport)

        await use_case.run_forever()

        assert (sync_root / "notes.txt").read_bytes() == b"AAAABBBB"
        assert _partials(sync_root) == []
        assert [m.file_path for m in metadata.saved] == ["notes.txt"]

    async def test_incomplete_push_leaves_existing_file_untouched(self, tmp_path: Path) -> None:
        """A stalled delta push must not degrade a file that is already correct.

        The chunks are written into a temporary copy; the real file is
        only replaced on completion. Without that, a transfer that
        stops halfway leaves the user with a file that is partly the
        old version and partly the new one — a state that was never a
        valid version of anything.
        """
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        destination = sync_root / "notes.txt"
        destination.write_bytes(b"OLD CONTENT!")

        transport = FakeTransferTransport()
        transport.pushes.append(
            _push("notes.txt", _chunk(b"NEW", index=0, offset=0), total_chunks=2)
        )
        use_case, metadata = _receiver(sync_root, transport)

        await use_case.run_forever()

        assert destination.read_bytes() == b"OLD CONTENT!"
        assert _partials(sync_root) == []
        assert metadata.saved == []

    async def test_incomplete_push_creates_no_file(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.append(
            _push("new.txt", _chunk(b"AAAA", index=0, offset=0), total_chunks=3)
        )
        use_case, _ = _receiver(sync_root, transport)

        await use_case.run_forever()

        assert not (sync_root / "new.txt").exists()
        assert _partials(sync_root) == []

    async def test_duplicate_chunk_does_not_complete_a_file_with_a_hole(
        self, tmp_path: Path
    ) -> None:
        """Counting arrivals instead of distinct indices would commit a hole here.

        Two chunks are expected; the same index arrives twice. A plain
        counter reaches 2 and finalizes a file whose second half was
        never received.
        """
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.extend(
            [
                _push("hole.txt", _chunk(b"AAAA", index=0, offset=0), total_chunks=2),
                _push("hole.txt", _chunk(b"AAAA", index=0, offset=0), total_chunks=2),
            ]
        )
        use_case, metadata = _receiver(sync_root, transport)

        await use_case.run_forever()

        assert not (sync_root / "hole.txt").exists()
        assert metadata.saved == []


class TestCleanup:
    async def test_cancellation_discards_partial_files(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = _OpenEndedTransport()
        use_case, _ = _receiver(sync_root, transport)

        task = asyncio.create_task(use_case.run_forever())
        await transport.queue.put(_push("big.bin", _chunk(b"AAAA", index=0), total_chunks=4))
        # Let the chunk be processed and the temporary file created.
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        assert _partials(sync_root), "expected a partial file before cancelling"

        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        assert _partials(sync_root) == []
        assert not (sync_root / "big.bin").exists()

    async def test_expired_partial_is_discarded(self, tmp_path: Path) -> None:
        """The sweeper's body, called directly so the test does not race a timer.

        `_abort_expired_partials` is what the periodic sweeper invokes;
        calling it directly keeps this deterministic while still
        exercising the real expiry decision and the real cleanup.
        """
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        destination = sync_root / "stalled.bin"
        partial = LocalFileReconstructor().begin_partial(destination)
        assert partial.exists()

        use_case, _ = _receiver(sync_root, FakeTransferTransport())
        stalled = _PendingFile(partial=partial, received_indices={0})
        stalled.last_activity = time.monotonic() - 3600.0
        use_case._pending["stalled.bin"] = stalled

        use_case._abort_expired_partials()

        assert not partial.exists()
        assert "stalled.bin" not in use_case._pending

    async def test_fresh_partial_is_not_swept(self, tmp_path: Path) -> None:
        """The sweeper must only discard stalled transfers, never active ones."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        partial = LocalFileReconstructor().begin_partial(sync_root / "active.bin")

        use_case, _ = _receiver(sync_root, FakeTransferTransport())
        use_case._pending["active.bin"] = _PendingFile(partial=partial, received_indices={0})

        use_case._abort_expired_partials()

        assert partial.exists()
        assert "active.bin" in use_case._pending

    async def test_refuses_to_track_unbounded_partial_files(self, tmp_path: Path) -> None:
        """A peer cannot make this device hold an unlimited number of open assemblies."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.extend(
            [
                _push("first.bin", _chunk(b"AAAA", index=0), total_chunks=4),
                _push("second.bin", _chunk(b"AAAA", index=0), total_chunks=4),
            ]
        )
        use_case, metadata = _receiver(sync_root, transport, limits=PushLimits(max_pending_files=1))

        await use_case.run_forever()

        assert not (sync_root / "second.bin").exists()
        assert metadata.saved == []


class TestTombstoneGuard:
    """A push must not resurrect a file this device has tombstoned (ADR-0028)."""

    async def _receiver_with_tombstone(
        self,
        sync_root: Path,
        transport: FakeTransferTransport,
        tombstone: VersionVector,
    ) -> tuple[ReceivePushedFilesUseCase, FakeMetadataRepository]:
        metadata = FakeMetadataRepository()
        await metadata.save_file_metadata(
            FileMetadata(
                file_path="gone.txt",
                version_vector=tombstone,
                last_modified=datetime.now(UTC),
                is_deleted=True,
            )
        )
        use_case = ReceivePushedFilesUseCase(
            transport=transport,
            sync_root=sync_root,
            file_reconstructor=LocalFileReconstructor(),
            metadata_repo=metadata,
            own_device_id=_DEVICE_ID,
            hasher=SHA256HashProvider(),
        )
        return use_case, metadata

    async def test_stale_push_for_a_tombstoned_file_is_refused(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.append(
            _push(
                "gone.txt",
                _chunk(b"stale content"),
                total_chunks=1,
                version_vector=VersionVector({"sender": 1}),
            )
        )
        # This device tombstoned the file at {receiver: 2} — strictly
        # newer than what the sender is pushing.
        use_case, metadata = await self._receiver_with_tombstone(
            sync_root, transport, VersionVector({"receiver": 2})
        )

        await use_case.run_forever()

        assert not (sync_root / "gone.txt").exists()
        assert _partials(sync_root) == []
        saved = metadata.saved[0]
        assert saved.is_deleted is True, "the tombstone must survive the refused push"

    async def test_push_without_a_version_never_beats_a_tombstone(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        transport.pushes.append(
            _push("gone.txt", _chunk(b"legacy sender"), total_chunks=1, version_vector=None)
        )
        use_case, metadata = await self._receiver_with_tombstone(
            sync_root, transport, VersionVector({"receiver": 1})
        )

        await use_case.run_forever()

        assert not (sync_root / "gone.txt").exists()

    async def test_content_causally_after_the_delete_clears_the_tombstone(
        self, tmp_path: Path
    ) -> None:
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        transport = FakeTransferTransport()
        # The sender's edit {sender: 2} strictly dominates the delete
        # {sender: 1}: work done after the deletion was known.
        transport.pushes.append(
            _push(
                "gone.txt",
                _chunk(b"recreated after the delete"),
                total_chunks=1,
                version_vector=VersionVector({"sender": 2}),
            )
        )
        use_case, metadata = await self._receiver_with_tombstone(
            sync_root, transport, VersionVector({"sender": 1})
        )

        await use_case.run_forever()

        assert (sync_root / "gone.txt").read_bytes() == b"recreated after the delete"
        saved = metadata.saved[-1]
        assert saved.is_deleted is False, "the tombstone is overridden by newer content"


class TestResumableTransfers:
    """Parked partials survive interruptions and resume cleanly (ADR-0032)."""

    _FP = "aa" * 32

    def _registry(self, tmp_path: Path) -> PartialTransferRegistry:
        return PartialTransferRegistry(tmp_path / "storage" / "partial_transfers.json")

    async def test_interrupted_transfer_resumes_after_a_restart(self, tmp_path: Path) -> None:
        """The core promise: a restart loses no received bytes.

        Run one receiver, feed it a partial push, cancel it (the
        shutdown path), then run a *fresh* receiver on the same sync
        root and registry and finish the push. The file must complete
        from the union of the two attempts.
        """
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)

        first = _OpenEndedTransport()
        receiver_a, _ = _receiver(sync_root, first, partial_registry=registry)
        task = asyncio.create_task(receiver_a.run_forever())
        await first.queue.put(
            _push(
                "big.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=2,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        assert _partials(sync_root), "expected a parked partial before cancelling"

        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        # Shutdown parked the assembly: bytes and bookkeeping stay.
        assert len(_partials(sync_root)) == 1

        second = FakeTransferTransport()
        second.pushes.append(
            _push(
                "big.bin",
                _chunk(b"BBBB", index=1, offset=4),
                # A sender that filtered against the parked inventory
                # declares only what it is actually sending.
                total_chunks=1,
                fingerprint=self._FP,
                push_id="attempt-2",
            )
        )
        receiver_b, metadata = _receiver(sync_root, second, partial_registry=registry)
        await receiver_b.run_forever()

        assert (sync_root / "big.bin").read_bytes() == b"AAAABBBB"
        assert [m.file_path for m in metadata.saved] == ["big.bin"]
        assert registry.get("big.bin") is None, "finalize clears the parked record"
        assert _partials(sync_root) == []

    async def test_duplicate_chunk_after_resume_is_not_rewritten(self, tmp_path: Path) -> None:
        """A retry that re-sends held chunks must not rewrite their bytes."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)
        transport = _OpenEndedTransport()
        use_case, _ = _receiver(sync_root, transport, partial_registry=registry)
        task = asyncio.create_task(use_case.run_forever())
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=3,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        partial = _partials(sync_root)[0]
        partial_mtime = partial.stat().st_mtime_ns

        # Same index, same declared fingerprint — the receiver skips it.
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=3,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        await asyncio.sleep(0.05)

        assert partial.stat().st_mtime_ns == partial_mtime, "duplicate was rewritten"
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def test_changed_fingerprint_discards_the_stale_partial(self, tmp_path: Path) -> None:
        """A different layout is a different file — never mixed into one."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)
        transport = _OpenEndedTransport()
        use_case, _ = _receiver(sync_root, transport, partial_registry=registry)
        task = asyncio.create_task(use_case.run_forever())
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=4,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        stale_partials = set(_partials(sync_root))

        # The sender changed the file between attempts: a new fingerprint.
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"BBBBBBBB", index=0, offset=0),
                total_chunks=2,
                fingerprint="bb" * 32,
                push_id="attempt-2",
            )
        )
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"CCCC", index=1, offset=8),
                total_chunks=2,
                fingerprint="bb" * 32,
                push_id="attempt-2",
            )
        )
        await asyncio.sleep(0.1)

        assert (sync_root / "file.bin").read_bytes() == b"BBBBBBBBCCCC"
        assert not stale_partials.intersection(set(_partials(sync_root)))
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def test_legacy_push_resets_a_resumable_pending(self, tmp_path: Path) -> None:
        """Mode purity: a push without resume keys starts a fresh assembly."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)
        transport = _OpenEndedTransport()
        use_case, _ = _receiver(sync_root, transport, partial_registry=registry)
        task = asyncio.create_task(use_case.run_forever())
        await transport.queue.put(
            _push(
                "file.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=3,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        first_partial = set(_partials(sync_root))

        # A peer without resumable support pushes the same path.
        await transport.queue.put(
            _push("file.bin", _chunk(b"BB", index=0, offset=0), total_chunks=1)
        )
        await asyncio.sleep(0.1)

        assert (sync_root / "file.bin").read_bytes() == b"BB"
        assert not first_partial.intersection(set(_partials(sync_root)))
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def test_filtered_retry_finalizes_on_its_own_total(self, tmp_path: Path) -> None:
        """A retry that sends only the missing chunk still completes the file.

        Attempt 1 declared 3 chunks and delivered 2; attempt 2 declares
        just the missing one (a sender filtering against the parked
        inventory). Finalizing on the *union* would wait forever;
        finalizing on per-attempt arrivals completes here.
        """
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)

        # Attempt 1: chunks 0 and 1 of 3 arrive; the connection dies.
        parked_pushes = _OpenEndedTransport()
        receiver_a, _ = _receiver(sync_root, parked_pushes, partial_registry=registry)
        task_a = asyncio.create_task(receiver_a.run_forever())
        await parked_pushes.queue.put(
            _push(
                "resume.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=3,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        await parked_pushes.queue.put(
            _push(
                "resume.bin",
                _chunk(b"BBBB", index=1, offset=4),
                total_chunks=3,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if registry.get("resume.bin") is not None:
                break
        assert registry.get("resume.bin") is not None
        task_a.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task_a

        # Attempt 2: only the missing chunk, declared as 1 of 1.
        retry = FakeTransferTransport()
        retry.pushes.append(
            _push(
                "resume.bin",
                _chunk(b"CCCC", index=2, offset=8),
                total_chunks=1,
                fingerprint=self._FP,
                push_id="attempt-2",
            )
        )
        receiver_b, metadata = _receiver(sync_root, retry, partial_registry=registry)
        await receiver_b.run_forever()

        assert (sync_root / "resume.bin").read_bytes() == b"AAAABBBBCCCC"
        assert [m.file_path for m in metadata.saved] == ["resume.bin"]

    async def test_destination_changed_mid_transfer_refuses_the_commit(
        self, tmp_path: Path
    ) -> None:
        """A pull or local edit landing mid-push must not be clobbered."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        destination = sync_root / "guarded.txt"
        destination.write_bytes(b"OLD")
        registry = self._registry(tmp_path)
        transport = _OpenEndedTransport()
        use_case, metadata = _receiver(sync_root, transport, partial_registry=registry)
        task = asyncio.create_task(use_case.run_forever())

        # Chunk one seeds the partial from the destination as it is now.
        await transport.queue.put(
            _push(
                "guarded.txt",
                _chunk(b"NEW!", index=0, offset=0),
                total_chunks=2,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        for _ in range(50):
            await asyncio.sleep(0.01)
            if _partials(sync_root):
                break
        assert _partials(sync_root)

        # A concurrent writer (a pull, a local edit) touches the
        # destination while the transfer is in flight.
        destination.write_bytes(b"USER EDIT")

        # Chunk two completes the declared set — the guard refuses it.
        await transport.queue.put(
            _push(
                "guarded.txt",
                _chunk(b"ER", index=1, offset=4),
                total_chunks=2,
                fingerprint=self._FP,
                push_id="attempt-1",
            )
        )
        await asyncio.sleep(0.1)

        assert destination.read_bytes() == b"USER EDIT", "the commit was not refused"
        assert metadata.saved == []
        assert registry.get("guarded.txt") is None, "refusal clears the parked record"
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def test_restored_record_with_missing_partial_is_discarded(self, tmp_path: Path) -> None:
        """A partial file that vanished is not resumed from nothing."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        registry = self._registry(tmp_path)
        # A record whose partial file does not exist on disk.
        registry.record(
            ParkedPartial(
                relative_path="ghost.bin",
                fingerprint=self._FP,
                partial_path=str(sync_root / ".ghost.bin.nope.part"),
                partial_size=4096,
                indices=(0,),
                version_counters=None,
                dest_mtime_ns=None,
                dest_size=None,
                updated_at=0.0,
            )
        )
        transport = FakeTransferTransport()
        transport.pushes.append(
            _push(
                "ghost.bin",
                _chunk(b"AAAA", index=0, offset=0),
                total_chunks=2,
                fingerprint=self._FP,
                push_id="attempt-2",
            )
        )
        use_case, metadata = _receiver(sync_root, transport, partial_registry=registry)

        await use_case.run_forever()

        # The stale record was dropped and the fresh push started
        # clean; one chunk of two parks a *new* record holding the
        # fresh chunk only (size 4, not the ghost's 4096).
        assert not (sync_root / "ghost.bin").exists()
        assert metadata.saved == []
        parked = registry.get("ghost.bin")
        assert parked is not None
        assert parked.indices == (0,)
        assert parked.partial_size == 4

    async def test_resumable_pending_is_not_swept_by_the_idle_timeout(self, tmp_path: Path) -> None:
        """Idleness parks a fingerprinted transfer; only legacy ones time out."""
        sync_root = tmp_path / "sync"
        sync_root.mkdir()
        partial = LocalFileReconstructor().begin_partial(sync_root / "parked.bin")
        use_case, _ = _receiver(sync_root, FakeTransferTransport())
        parked = _PendingFile(partial=partial, received_indices={0}, fingerprint=self._FP)
        parked.last_activity = time.monotonic() - 3600.0
        use_case._pending["parked.bin"] = parked

        use_case._abort_expired_partials()

        assert partial.exists(), "the parked partial was discarded on idleness"
        assert "parked.bin" in use_case._pending
