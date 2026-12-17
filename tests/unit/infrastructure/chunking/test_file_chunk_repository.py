"""Unit tests for `securesync.infrastructure.chunking.file_chunk_repository.FileChunkRepository`."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from securesync.domain.chunk import ChunkAlgorithm, ChunkCollection, ChunkHash, ChunkMetadata
from securesync.infrastructure.chunking.file_chunk_repository import (
    FileChunkRepository,
    decode_manifest,
)
from securesync.shared.exceptions import ChunkEngineError
from tests.platform import running_as_root

# Written by the orjson-based releases for `_previous_release_collection()`:
# compact separators and raw UTF-8 text. Existing caches hold manifests in
# exactly this layout, so new writes must match it and reads must accept it.
PREVIOUS_RELEASE_MANIFEST = (
    '{"source_path":"گزارش ۱.bin","chunk_size":4,"total_size":6,"chunks":['
    '{"chunk_id":"chunk-0","index":0,"size":4,"offset":0,'
    '"chunk_hash":{"algorithm":"sha256","digest":"' + "ab" * 32 + '"},'
    '"created_at":"2026-12-16T12:00:00+00:00"},'
    '{"chunk_id":"chunk-1","index":1,"size":2,"offset":4,"chunk_hash":null,'
    '"created_at":"2026-12-16T12:00:01.500000+00:00"}]}'
).encode("utf-8")


def _make_collection(source_path: Path, *, with_hashes: bool = True) -> ChunkCollection:
    def _metadata(index: int, size: int, offset: int) -> ChunkMetadata:
        chunk_hash = (
            ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest=f"{index:064d}")
            if with_hashes
            else None
        )
        return ChunkMetadata(
            chunk_id=f"chunk-{index}",
            index=index,
            size=size,
            offset=offset,
            chunk_hash=chunk_hash,
        )

    chunks = (_metadata(0, 4, 0), _metadata(1, 4, 4), _metadata(2, 2, 8))
    return ChunkCollection(source_path=source_path, chunk_size=4, total_size=10, chunks=chunks)


def _previous_release_collection() -> ChunkCollection:
    return ChunkCollection(
        source_path=Path("گزارش ۱.bin"),
        chunk_size=4,
        total_size=6,
        chunks=(
            ChunkMetadata(
                chunk_id="chunk-0",
                index=0,
                size=4,
                offset=0,
                chunk_hash=ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest="ab" * 32),
                created_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
            ),
            ChunkMetadata(
                chunk_id="chunk-1",
                index=1,
                size=2,
                offset=4,
                created_at=datetime(2026, 12, 16, 12, 0, 1, 500000, tzinfo=UTC),
            ),
        ),
    )


@pytest.fixture
def repository(tmp_path: Path) -> FileChunkRepository:
    """A `FileChunkRepository` backed by a fresh temporary storage directory."""
    return FileChunkRepository(storage_dir=tmp_path / "manifests")


class TestSaveAndLoad:
    """Tests for the save/load round trip."""

    def test_load_before_save_returns_none(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """Loading a manifest that was never saved returns `None`, not an error."""
        assert repository.load(tmp_path / "never_saved.bin") is None

    def test_round_trip_preserves_every_field(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """Saving then loading reproduces an equal `ChunkCollection`."""
        source = tmp_path / "file.bin"
        collection = _make_collection(source)

        repository.save(collection)
        loaded = repository.load(source)

        assert loaded == collection

    def test_round_trip_preserves_unhashed_chunks(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """A manifest whose chunks have no recorded hash round-trips `None` correctly."""
        source = tmp_path / "file.bin"
        collection = _make_collection(source, with_hashes=False)

        repository.save(collection)
        loaded = repository.load(source)

        assert loaded is not None
        assert all(chunk.chunk_hash is None for chunk in loaded.chunks)

    def test_round_trip_empty_collection(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """An empty-file manifest (zero chunks) round-trips correctly."""
        source = tmp_path / "empty.bin"
        collection = ChunkCollection(source_path=source, chunk_size=4, total_size=0, chunks=())

        repository.save(collection)
        loaded = repository.load(source)

        assert loaded == collection

    def test_save_creates_storage_directory(self, tmp_path: Path) -> None:
        """The storage directory is created on first save if it doesn't exist."""
        storage_dir = tmp_path / "does" / "not" / "exist" / "yet"
        repository = FileChunkRepository(storage_dir=storage_dir)
        collection = _make_collection(tmp_path / "file.bin")

        repository.save(collection)

        assert storage_dir.is_dir()

    def test_second_save_overwrites_first(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """Saving a new manifest for the same source path replaces the old one."""
        source = tmp_path / "file.bin"
        first = _make_collection(source)
        second = ChunkCollection(source_path=source, chunk_size=4, total_size=0, chunks=())

        repository.save(first)
        repository.save(second)
        loaded = repository.load(source)

        assert loaded == second

    def test_relative_and_absolute_paths_to_same_file_share_a_manifest(
        self, repository: FileChunkRepository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The manifest is keyed by resolved path, not the literal path string given."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "sub").mkdir()
        absolute_path = tmp_path / "sub" / "file.bin"
        relative_path = Path("sub") / "file.bin"

        repository.save(_make_collection(absolute_path))
        loaded = repository.load(relative_path)

        assert loaded is not None
        assert loaded.source_path == absolute_path

    def test_different_files_get_different_manifests(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """Two different source paths never collide onto the same manifest."""
        first_source = tmp_path / "a.bin"
        second_source = tmp_path / "b.bin"
        repository.save(_make_collection(first_source, with_hashes=False))
        repository.save(_make_collection(second_source, with_hashes=True))

        loaded_first = repository.load(first_source)
        loaded_second = repository.load(second_source)

        assert loaded_first is not None
        assert loaded_second is not None
        assert loaded_first.chunks[0].chunk_hash is None
        assert loaded_second.chunks[0].chunk_hash is not None

    @pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits don't apply on Windows")
    @pytest.mark.skipif(running_as_root(), reason="root bypasses permission checks")
    def test_save_failure_raises_chunk_engine_error(self, tmp_path: Path) -> None:
        """A storage directory that can't be created or written raises `ChunkEngineError`."""
        readonly_parent = tmp_path / "readonly"
        readonly_parent.mkdir()
        readonly_parent.chmod(0o555)
        repository = FileChunkRepository(storage_dir=readonly_parent / "manifests")
        try:
            with pytest.raises(ChunkEngineError):
                repository.save(_make_collection(tmp_path / "file.bin"))
        finally:
            readonly_parent.chmod(0o755)


class TestCorruptManifest:
    """Tests for handling an unreadable or malformed manifest on disk."""

    def test_corrupted_json_raises_chunk_engine_error(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """A non-JSON manifest raises `ChunkEngineError`, not a raw parser error."""
        source = tmp_path / "file.bin"
        repository.save(_make_collection(source))
        manifest_path = repository._manifest_path(source)
        manifest_path.write_bytes(b"{ not valid json")

        with pytest.raises(ChunkEngineError):
            repository.load(source)

    def test_manifest_missing_required_field_raises_chunk_engine_error(
        self, repository: FileChunkRepository, tmp_path: Path
    ) -> None:
        """A structurally incomplete manifest raises `ChunkEngineError`."""
        source = tmp_path / "file.bin"
        repository.save(_make_collection(source))
        manifest_path = repository._manifest_path(source)
        manifest_path.write_bytes(b'{"source_path": "file.bin"}')

        with pytest.raises(ChunkEngineError):
            repository.load(source)

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param(b'{"source_path": "file.bin", "total_size": NaN}', id="nan"),
            pytest.param(b'{"source_path": "file.bin", "total_size": -Infinity}', id="infinity"),
            pytest.param(b"\xef\xbb\xbf" + PREVIOUS_RELEASE_MANIFEST, id="byte-order-mark"),
            pytest.param(b'{"source_path": "\xff"}', id="invalid-utf8"),
            pytest.param(b"[]", id="top-level-array"),
            pytest.param(b"[" * 100_000, id="deep-nesting"),
        ],
    )
    def test_malformed_manifest_raises_chunk_engine_error(
        self, repository: FileChunkRepository, tmp_path: Path, payload: bytes
    ) -> None:
        """Malformed input is a `ChunkEngineError`, never a raw decoder or recursion error."""
        source = tmp_path / "file.bin"
        repository.save(_make_collection(source))
        repository._manifest_path(source).write_bytes(payload)

        with pytest.raises(ChunkEngineError):
            repository.load(source)


class TestManifestFormat:
    """The on-disk layout stays compatible with manifests already in users' caches."""

    def test_save_writes_the_previous_release_byte_layout(
        self, repository: FileChunkRepository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        collection = _previous_release_collection()

        repository.save(collection)

        assert repository._manifest_path(collection.source_path).read_bytes() == (
            PREVIOUS_RELEASE_MANIFEST
        )

    def test_load_reads_a_manifest_from_the_previous_release(
        self, repository: FileChunkRepository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        collection = _previous_release_collection()
        manifest_path = repository._manifest_path(collection.source_path)
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_bytes(PREVIOUS_RELEASE_MANIFEST)

        assert repository.load(collection.source_path) == collection

    def test_decode_manifest_returns_the_json_object(self) -> None:
        payload = decode_manifest(PREVIOUS_RELEASE_MANIFEST)

        assert payload["source_path"] == "گزارش ۱.bin"
        assert payload["chunks"][1]["chunk_hash"] is None
