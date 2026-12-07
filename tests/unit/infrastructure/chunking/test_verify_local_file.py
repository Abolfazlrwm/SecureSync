"""The integrity check compares bytes with one cached layout, never repairing state."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from securesync.domain.chunk import ChunkAlgorithm, ChunkCollection, ChunkHash, ChunkMetadata
from securesync.infrastructure.chunking import verify_local_file as verifier
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository


def record(path: Path, repository: FileChunkRepository, parts: list[bytes]) -> ChunkCollection:
    chunks = []
    offset = 0
    for index, data in enumerate(parts):
        digest = ChunkHash(ChunkAlgorithm.SHA256, hashlib.sha256(data).hexdigest())
        chunks.append(ChunkMetadata(str(index), index, len(data), offset, digest))
        offset += len(data)
    manifest = ChunkCollection(path, 4, offset, tuple(chunks))
    repository.save(manifest)
    return manifest


@pytest.mark.parametrize("parts", [[], [b"abcd", b"abcd", b"x"], [b"a" * 700_000, b"b", b"cc"]])
def test_compares_stored_boundaries_even_for_empty_and_variable_chunks(tmp_path, parts):
    shared = tmp_path / "shared"
    shared.mkdir()
    target = shared / "report"
    target.write_bytes(b"".join(parts))
    repo = FileChunkRepository(tmp_path / "cache")
    record(target, repo, parts)
    cache = next((tmp_path / "cache").iterdir())
    before = cache.read_bytes(), cache.stat().st_mtime_ns, target.stat().st_mtime_ns
    result = verifier.verify_local_file(shared, "report", repo)
    assert result.status == "verified"
    assert (cache.read_bytes(), cache.stat().st_mtime_ns, target.stat().st_mtime_ns) == before


def test_distinguishes_missing_modified_and_untracked(tmp_path):
    target = tmp_path / "report"
    repo = FileChunkRepository(tmp_path / "cache")
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "untracked"
    assert not (tmp_path / "cache").exists()
    record(target, repo, [b"abcd", b"efgh"])
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "missing"
    target.write_bytes(b"abcdefgx")
    result = verifier.verify_local_file(tmp_path, "report", repo)
    assert (result.status, result.chunk_index) == ("modified", 1)
    target.write_bytes(b"abc")
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "modified"


def test_incomplete_layout_and_unreadable_baseline_are_errors(tmp_path):
    target = tmp_path / "report"
    target.write_bytes(b"abcd")
    repo = FileChunkRepository(tmp_path / "cache")
    manifest = record(target, repo, [b"abcd"])
    repo.save(replace(manifest, chunks=(replace(manifest.chunks[0], offset=1),)))
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "error"
    cache = next((tmp_path / "cache").iterdir())
    cache.write_bytes(b"not JSON")
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "error"
    assert cache.read_bytes() == b"not JSON"


def test_detected_mid_scan_edit_is_inconclusive(tmp_path, monkeypatch):
    target = tmp_path / "report"
    target.write_bytes(b"abcd")
    repo = FileChunkRepository(tmp_path / "cache")
    record(target, repo, [b"abcd"])
    compare = verifier._compare

    def edit_after_read(stream, name, manifest):
        result = compare(stream, name, manifest)
        target.write_bytes(b"operator edit")
        return result

    monkeypatch.setattr(verifier, "_compare", edit_after_read)
    assert verifier.verify_local_file(tmp_path, "report", repo).status == "unstable"
    assert target.read_bytes() == b"operator edit"
