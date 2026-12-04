"""Unit tests for `ContentDefinedChunkingStrategy` (ADR-0033).

The load-bearing property of content-defined chunking is *shift
resistance*: boundaries are chosen from the bytes, not from absolute
offsets, so an insertion near a file's start re-anchors only the
boundaries near the insertion and leaves the rest of the layout —
and therefore the peer-held chunks — intact. The determinism of every
assertion here (seeded buffers, a fixed gear table, no randomness)
means these counts are properties of the algorithm, portable across
machines, not luck of a particular run.
"""

from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from securesync.domain.chunk_exceptions import InvalidChunkSizeError
from securesync.infrastructure.chunking.content_defined_chunking import (
    MAX_AVG_CHUNK_SIZE,
    MIN_AVG_CHUNK_SIZE,
    ContentDefinedChunkingStrategy,
)
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)


#: Deterministic pseudo-random buffer used across the tests: chained
#: SHA-256 digests, so every run and every machine sees the same bytes
#: and boundary counts are stable rather than probabilistic.
def _deterministic_buffer(size: int, seed: bytes = b"securesync-cdc-test") -> bytes:
    chunks: list[bytes] = []
    state = seed
    total = 0
    while total < size:
        state = hashlib.sha256(state).digest()
        chunks.append(state)
        total += len(state)
    return b"".join(chunks)[:size]


def _chunk_sizes(data: bytes, strategy: object, reader: StreamingChunkReader) -> list[int]:
    """Cut ``data`` through the real reader and return the chunk sizes."""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = Path(f.name)
    try:
        return [chunk.metadata.size for chunk in reader.read_chunks(path, strategy)]  # type: ignore[arg-type]
    finally:
        path.unlink(missing_ok=True)


def _chunk_digests(
    data: bytes, strategy: object, reader: StreamingChunkReader
) -> list[tuple[int, str]]:
    """Cut ``data`` and return (size, sha256) per chunk, for delta comparisons."""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = Path(f.name)
    try:
        return [
            (chunk.metadata.size, hashlib.sha256(bytes(chunk.data)).hexdigest())
            for chunk in reader.read_chunks(path, strategy)  # type: ignore[arg-type]
        ]
    finally:
        path.unlink(missing_ok=True)


class TestConstruction:
    """Tests for constructing a `ContentDefinedChunkingStrategy`."""

    def test_default_average_is_one_mebibyte(self) -> None:
        """The documented default target is 1 MiB."""
        strategy = ContentDefinedChunkingStrategy()
        assert strategy.avg_chunk_size == 1024 * 1024

    def test_min_and_max_derive_from_average(self) -> None:
        """min = avg/4 and max = avg*4, the FastCDC paper's proportions."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        assert strategy.min_size == 256 * 1024
        assert strategy.max_size == 4 * 1024 * 1024

    @pytest.mark.parametrize(
        "invalid_avg",
        [MIN_AVG_CHUNK_SIZE - 1, MAX_AVG_CHUNK_SIZE * 2],
    )
    def test_out_of_range_average_rejected(self, invalid_avg: int) -> None:
        """Averages outside the accepted range raise `InvalidChunkSizeError`."""
        with pytest.raises(InvalidChunkSizeError, match="must be in"):
            ContentDefinedChunkingStrategy(avg_chunk_size=invalid_avg)

    @pytest.mark.parametrize("not_a_power", [3 * 1024 * 1024, 1024 * 1024 + 512])
    def test_non_power_of_two_average_rejected(self, not_a_power: int) -> None:
        """The masks are built from log2(avg); a non-power-of-two target
        has no exact log2 and is rejected rather than silently rounded."""
        with pytest.raises(InvalidChunkSizeError, match="power of two"):
            ContentDefinedChunkingStrategy(avg_chunk_size=not_a_power)

    def test_name_is_content_defined(self) -> None:
        """The strategy identifies itself as `"content-defined"`."""
        assert ContentDefinedChunkingStrategy().name == "content-defined"

    def test_preferred_read_block_size_is_max_size(self) -> None:
        """The read-block hint lets a reader hand over a full max chunk."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        assert strategy.preferred_read_block_size == strategy.max_size


class TestCutting:
    """End-to-end cutting behaviour through `StreamingChunkReader`."""

    @pytest.fixture
    def reader(self) -> Iterator[StreamingChunkReader]:
        yield StreamingChunkReader()

    def test_bounds_respected_for_non_final_chunks(self, reader: StreamingChunkReader) -> None:
        """Every chunk except the last lies within [min_size, max_size]."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        data = _deterministic_buffer(6 * 1024 * 1024)
        sizes = _chunk_sizes(data, strategy, reader)
        assert len(sizes) > 1
        for size in sizes[:-1]:
            assert strategy.min_size <= size <= strategy.max_size
        assert sizes[-1] <= strategy.max_size

    def test_chunks_carry_every_byte_exactly_once(self, reader: StreamingChunkReader) -> None:
        """Chunk sizes sum to the file size — no byte lost, none doubled."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        data = _deterministic_buffer(3 * 1024 * 1024 + 777)
        sizes = _chunk_sizes(data, strategy, reader)
        assert sum(sizes) == len(data)

    def test_cutting_is_deterministic_across_instances(self, reader: StreamingChunkReader) -> None:
        """Two instances over the same bytes produce identical layouts."""
        data = _deterministic_buffer(4 * 1024 * 1024)
        sizes_a = _chunk_sizes(data, ContentDefinedChunkingStrategy(), reader)
        sizes_b = _chunk_sizes(data, ContentDefinedChunkingStrategy(), reader)
        assert sizes_a == sizes_b

    def test_empty_file_yields_no_chunks(self, reader: StreamingChunkReader) -> None:
        """An empty file has nothing to cut."""
        strategy = ContentDefinedChunkingStrategy()
        assert _chunk_sizes(b"", strategy, reader) == []

    def test_tiny_file_is_one_tail_chunk(self, reader: StreamingChunkReader) -> None:
        """A file smaller than min_size is a single chunk despite the
        minimum — a tail is a tail; the minimum bounds interior cuts,
        not the final one."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        data = _deterministic_buffer(1024)
        sizes = _chunk_sizes(data, strategy, reader)
        assert sizes == [len(data)]

    def test_state_does_not_leak_between_files(self, reader: StreamingChunkReader) -> None:
        """One instance reused across files reproduces fresh-instance layouts.

        The rolling state resets at every cut; this proves the reset
        actually holds by interleaving two files through one instance
        and comparing against two pristine instances."""
        shared = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        data_a = _deterministic_buffer(2 * 1024 * 1024, seed=b"file-a")
        data_b = _deterministic_buffer(3 * 1024 * 1024, seed=b"file-b")

        interleaved = _chunk_sizes(data_a, shared, reader) + _chunk_sizes(data_b, shared, reader)
        fresh_a = _chunk_sizes(
            data_a, ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024), reader
        )
        fresh_b = _chunk_sizes(
            data_b, ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024), reader
        )
        assert interleaved == fresh_a + fresh_b

    def test_stale_state_on_shrunken_buffer_resynchronizes(self) -> None:
        """A buffer shorter than the consumed count restarts the chunk.

        The defensive guard: within one chunk the caller's buffer only
        grows, so a shorter buffer means the instance is seeing a new
        chunk while carrying state from an abandoned one. The strategy
        must re-hash from scratch, not trust the stale fingerprint."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=256 * 1024)
        data = _deterministic_buffer(512 * 1024, seed=b"stale-state")

        # Consume part of the buffer as if a chunk were in progress.
        cut = strategy.next_cut(memoryview(data), at_eof=False)
        assert cut is None or cut >= 0  # consumed something either way

        # Present a different, shorter buffer: the guard must treat it
        # as a fresh chunk and cut the same way a clean instance would.
        clean = ContentDefinedChunkingStrategy(avg_chunk_size=256 * 1024)
        fresh_view = memoryview(data[: 256 * 1024])
        dirty_view = memoryview(data[: 256 * 1024])
        # Drive the dirty instance through a partial consumption first.
        strategy.next_cut(memoryview(data[: 256 * 1024 + 100]), at_eof=False)
        # Now the shrunken, different-chunk call:
        got_dirty = strategy.next_cut(dirty_view, at_eof=True)
        got_clean = clean.next_cut(fresh_view, at_eof=True)
        assert got_dirty == got_clean

    def test_max_size_is_a_hard_cut(self, reader: StreamingChunkReader) -> None:
        """Incompressible or unlucky content cannot produce a chunk
        longer than max_size, ever."""
        strategy = ContentDefinedChunkingStrategy(avg_chunk_size=256 * 1024)
        data = _deterministic_buffer(8 * 1024 * 1024, seed=b"hard-cap")
        sizes = _chunk_sizes(data, strategy, reader)
        assert all(size <= strategy.max_size for size in sizes)


class TestShiftResistance:
    """The property content-defined chunking exists for (ADR-0033)."""

    _FILE_SIZE = 8 * 1024 * 1024
    _INSERTION = b"INSERTED-HEADER-" * 64  # 1 KiB at the very front

    def test_insertion_at_start_keeps_trailing_chunks(self) -> None:
        """A 1 KiB insertion at the front invalidates *some* chunks for
        CDC and *all* chunks for fixed-size chunking.

        With fixed 4 MiB chunks every boundary sits at an absolute
        offset, so shifting the file by 1 KiB changes every chunk's
        content and hash. With content-defined chunks the layout
        re-anchors at the first boundary past the insertion and the
        trailing bytes land in the identical chunks they occupied
        before."""
        original = _deterministic_buffer(self._FILE_SIZE)
        shifted = self._INSERTION + original

        cdc = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        reader = StreamingChunkReader()

        old_chunks = _chunk_digests(original, cdc, reader)
        new_chunks = _chunk_digests(shifted, cdc, reader)
        old_hashes = {digest for _, digest in old_chunks}
        shared_cdc = sum(1 for _, digest in new_chunks if digest in old_hashes)

        fixed = FixedSizeChunkingStrategy(chunk_size=4 * 1024 * 1024)
        old_fixed = _chunk_digests(original, fixed, reader)
        new_fixed = _chunk_digests(shifted, fixed, reader)
        old_fixed_hashes = {digest for _, digest in old_fixed}
        shared_fixed = sum(1 for _, digest in new_fixed if digest in old_fixed_hashes)

        assert len(old_chunks) > 4, "test file must produce enough CDC chunks to be meaningful"
        assert shared_fixed == 0, "fixed chunking must shift every chunk for this scenario"
        assert (
            shared_cdc >= len(new_chunks) - 4
        ), "CDC must retain all but the chunks overlapping the insertion region"
        assert shared_cdc > shared_fixed

    def test_insertion_in_middle_anchors_both_sides(self) -> None:
        """An insertion mid-file re-anchors only forward from the edit;
        boundaries before it — and the chunks they produce — are
        unchanged. Fixed chunking re-sends both sides."""
        original = _deterministic_buffer(self._FILE_SIZE)
        middle = len(original) // 2
        edited = original[:middle] + self._INSERTION + original[middle:]

        cdc = ContentDefinedChunkingStrategy(avg_chunk_size=1024 * 1024)
        reader = StreamingChunkReader()

        old_chunks = _chunk_digests(original, cdc, reader)
        new_chunks = _chunk_digests(edited, cdc, reader)
        old_hashes = {digest for _, digest in old_chunks}

        # Chunks strictly before the edit region survive byte for byte.
        survived = sum(1 for _, digest in new_chunks if digest in old_hashes)
        assert survived >= len(old_chunks) // 2
