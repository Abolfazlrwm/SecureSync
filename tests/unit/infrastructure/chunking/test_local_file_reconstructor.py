"""Unit tests for LocalFileReconstructor."""

from __future__ import annotations

from pathlib import Path

import pytest

from securesync.domain.chunk import Chunk, ChunkAlgorithm, ChunkHash, ChunkMetadata
from securesync.domain.reconstruction import ByteMove
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.shared.exceptions import ChunkEngineError


def _chunk(index: int, offset: int, data: bytes, digest: str) -> Chunk:
    metadata = ChunkMetadata(
        chunk_id=f"c{index}",
        index=index,
        size=len(data),
        offset=offset,
        chunk_hash=ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest=digest),
    )
    return Chunk(metadata=metadata, data=data)


class TestWriteChunkAtOffset:
    """Tests for writing chunks into their correct position in a target file."""

    def test_creates_a_new_file(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"
        LocalFileReconstructor().write_chunk_at_offset(destination, _chunk(0, 0, b"AAAA", "a" * 64))

        assert destination.read_bytes() == b"AAAA"

    def test_creates_parent_directories(self, tmp_path: Path) -> None:
        destination = tmp_path / "nested" / "dir" / "out.bin"
        LocalFileReconstructor().write_chunk_at_offset(destination, _chunk(0, 0, b"AAAA", "a" * 64))

        assert destination.exists()

    def test_chunks_written_out_of_order_reassemble_correctly(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"
        reconstructor = LocalFileReconstructor()

        reconstructor.write_chunk_at_offset(destination, _chunk(1, 4, b"BBBB", "b" * 64))
        reconstructor.write_chunk_at_offset(destination, _chunk(0, 0, b"AAAA", "a" * 64))

        assert destination.read_bytes() == b"AAAABBBB"

    def test_overwriting_one_chunk_does_not_disturb_others(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"
        reconstructor = LocalFileReconstructor()
        reconstructor.write_chunk_at_offset(destination, _chunk(0, 0, b"AAAA", "a" * 64))
        reconstructor.write_chunk_at_offset(destination, _chunk(1, 4, b"BBBB", "b" * 64))

        reconstructor.write_chunk_at_offset(destination, _chunk(1, 4, b"CCCC", "c" * 64))

        assert destination.read_bytes() == b"AAAACCCC"


class TestPartialLifecycle:
    """Tests for assembling a file in a temporary sibling, then committing it."""

    def test_begin_partial_returns_a_separate_file(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"

        partial = LocalFileReconstructor().begin_partial(destination)

        assert partial.exists()
        assert partial != destination
        assert partial.parent == destination.parent, "temp must be on the same filesystem"
        assert not destination.exists(), "the real path must not exist until commit"

    def test_begin_partial_seeds_from_the_existing_file(self, tmp_path: Path) -> None:
        """A delta push only sends changed chunks; the rest comes from the current file."""
        destination = tmp_path / "out.bin"
        destination.write_bytes(b"OLDCONTENT")

        partial = LocalFileReconstructor().begin_partial(destination)

        assert partial.read_bytes() == b"OLDCONTENT"

    def test_commit_moves_the_partial_into_place(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"
        destination.write_bytes(b"OLD")
        reconstructor = LocalFileReconstructor()
        partial = reconstructor.begin_partial(destination)
        reconstructor.write_chunk_at_offset(partial, _chunk(0, 0, b"NEW", "a" * 64))

        reconstructor.commit_partial(destination, partial)

        assert destination.read_bytes() == b"NEW"
        assert not partial.exists(), "the temporary file must not survive a commit"

    def test_abort_leaves_the_original_untouched(self, tmp_path: Path) -> None:
        destination = tmp_path / "out.bin"
        destination.write_bytes(b"OLD")
        reconstructor = LocalFileReconstructor()
        partial = reconstructor.begin_partial(destination)
        reconstructor.write_chunk_at_offset(partial, _chunk(0, 0, b"NEW", "a" * 64))

        reconstructor.abort_partial(partial)

        assert destination.read_bytes() == b"OLD"
        assert not partial.exists()

    def test_abort_is_idempotent(self, tmp_path: Path) -> None:
        """Cleanup runs on several paths; a second call must not raise."""
        reconstructor = LocalFileReconstructor()
        partial = reconstructor.begin_partial(tmp_path / "out.bin")

        reconstructor.abort_partial(partial)
        reconstructor.abort_partial(partial)

        assert not partial.exists()

    def test_partial_files_are_hidden_and_named_for_cleanup(self, tmp_path: Path) -> None:
        """Name shape matters: `*.part` is what leftover-cleanup tooling looks for."""
        partial = LocalFileReconstructor().begin_partial(tmp_path / "out.bin")

        assert partial.name.startswith(".")
        assert partial.suffix == ".part"


class TestAssembleImage:
    """Building the declared layout image from mixed sources (ADR-0034).

    A layout-aware delta transfer splits the evidence: arriving chunks
    sit in an unseeded scratch at the sender's offsets, held content in
    a read-only source at its baseline offsets. The assembled image must
    place every declared range exactly, and every out-of-bounds or
    short-source case must fail loudly with no image left behind.
    """

    def _write(self, tmp_path: Path, name: str, content: bytes) -> Path:
        path = tmp_path / name
        path.write_bytes(content)
        return path

    def test_moves_from_two_sources_build_the_declared_image(self, tmp_path: Path) -> None:
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"NEWNEW")  # arrived chunks
        held = self._write(tmp_path, "x.bin", b"held1held2XX")  # read-only baseline
        moves = [
            # arriving chunk at the sender's offset 0 -> image offset 0
            ByteMove(source_index=0, source_offset=0, destination_offset=0, size=6),
            # baseline chunk (held at 5) belongs at image offset 6
            ByteMove(source_index=1, source_offset=5, destination_offset=6, size=5),
            # another baseline chunk (held at 0) placed after an insertion
            ByteMove(source_index=1, source_offset=0, destination_offset=11, size=5),
        ]

        image = reconstructor.assemble_image([scratch, held], moves, total_size=16)

        assert image.read_bytes() == b"NEWNEWheld2held1"
        # Sources are read-only and the scratch is left for the caller
        # to abort.
        assert held.read_bytes() == b"held1held2XX"
        assert scratch.exists()

    def test_unreferenced_source_is_never_touched(self, tmp_path: Path) -> None:
        """A source no move names must not be opened or required to exist."""
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"ONLY")
        missing = tmp_path / "nonexistent.bin"
        moves = [ByteMove(source_index=0, source_offset=0, destination_offset=0, size=4)]

        image = reconstructor.assemble_image([scratch, missing], moves, total_size=4)

        assert image.read_bytes() == b"ONLY"

    def test_image_is_exactly_total_size(self, tmp_path: Path) -> None:
        """Regions no move covers are zeroes, and the size is exact."""
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"AB")
        moves = [ByteMove(source_index=0, source_offset=0, destination_offset=2, size=2)]

        image = reconstructor.assemble_image([scratch], moves, total_size=5)

        assert image.read_bytes() == b"\x00\x00AB\x00"

    def test_move_reading_past_a_source_fails_and_cleans_up(self, tmp_path: Path) -> None:
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"short")
        moves = [ByteMove(source_index=0, source_offset=0, destination_offset=0, size=64)]

        with pytest.raises(ChunkEngineError):
            reconstructor.assemble_image([scratch], moves, total_size=64)

        assert not list(tmp_path.glob("*.img")), "a failed assembly must leave no image"

    def test_move_writing_past_total_size_fails_and_cleans_up(self, tmp_path: Path) -> None:
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"chunks")
        moves = [ByteMove(source_index=0, source_offset=0, destination_offset=4, size=6)]

        with pytest.raises(ChunkEngineError):
            reconstructor.assemble_image([scratch], moves, total_size=4)

        assert not list(tmp_path.glob("*.img"))

    def test_unknown_source_index_fails_and_cleans_up(self, tmp_path: Path) -> None:
        reconstructor = LocalFileReconstructor()
        scratch = self._write(tmp_path, ".x.part", b"data")
        moves = [ByteMove(source_index=7, source_offset=0, destination_offset=0, size=4)]

        with pytest.raises(ChunkEngineError):
            reconstructor.assemble_image([scratch], moves, total_size=4)

        assert not list(tmp_path.glob("*.img"))

    def test_begin_partial_unseeded_starts_empty(self, tmp_path: Path) -> None:
        """`seed=False` exists for layout assemblies: no copy, empty scratch."""
        reconstructor = LocalFileReconstructor()
        destination = self._write(tmp_path, "out.bin", b"OLD CONTENT")

        partial = reconstructor.begin_partial(destination, seed=False)

        assert partial.stat().st_size == 0
        reconstructor.abort_partial(partial)
