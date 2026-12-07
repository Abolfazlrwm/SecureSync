"""Read-only comparison of one local file with its recorded manifest."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from securesync.domain.chunk import ChunkAlgorithm, ChunkCollection
from securesync.domain.chunking import ChunkRepository
from securesync.shared.exceptions import ChunkEngineError
from securesync.shared.safe_path import UnsafePathError, resolve_within

_READ_SIZE = 256 * 1024
VerificationStatus = Literal["verified", "modified", "missing", "untracked", "unstable", "error"]


@dataclass(frozen=True, slots=True)
class FileVerification:
    path: str
    status: VerificationStatus
    detail: str
    chunk_index: int | None = None


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _valid_layout(manifest: ChunkCollection) -> bool:
    offset = 0
    for entry in manifest.chunks:
        if (
            type(entry.size) is not int
            or entry.size <= 0
            or type(entry.offset) is not int
            or entry.offset != offset
            or entry.chunk_hash is None
            or entry.chunk_hash.algorithm != ChunkAlgorithm.SHA256
            or not re.fullmatch(r"[0-9a-f]{64}", entry.chunk_hash.digest)
        ):
            return False
        offset += entry.size
    return type(manifest.total_size) is int and offset == manifest.total_size


def _compare(stream: BinaryIO, name: str, manifest: ChunkCollection) -> FileVerification:
    for entry in manifest.chunks:
        assert entry.chunk_hash is not None  # checked once by _valid_layout
        remaining = entry.size
        digest = hashlib.sha256()
        while remaining:
            block = stream.read(min(remaining, _READ_SIZE))
            if not block:
                return FileVerification(name, "modified", "file is shorter than the baseline")
            digest.update(block)
            remaining -= len(block)
        if digest.hexdigest() != entry.chunk_hash.digest:
            return FileVerification(name, "modified", "chunk digest differs", entry.index)
    if stream.read(1):
        return FileVerification(name, "modified", "file is longer than the baseline")
    return FileVerification(name, "verified", "matches the recorded baseline")


def _open_readonly(path: str, flags: int) -> int:
    # A named pipe must not block the CLI before fstat can reject it.
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))


def verify_local_file(root: Path, name: str, repository: ChunkRepository) -> FileVerification:
    """Compare recorded ranges, independent of the device's current chunking strategy.

    The manifest is a local baseline, not a signature. Open the requested file,
    never a target taken from the manifest. Give an inconclusive result if the
    opened file or its directory entry observably changes during the scan.
    """
    try:
        target = resolve_within(root, name)
        manifest = repository.load(target)
        if manifest is None:
            return FileVerification(name, "untracked", "no recorded baseline")
        if manifest.source_path.resolve() != target or not _valid_layout(manifest):
            return FileVerification(name, "error", "invalid baseline for this file")
        with open(target, "rb", opener=_open_readonly) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                return FileVerification(name, "error", "not a regular file")
            if before.st_size != manifest.total_size:
                result = FileVerification(name, "modified", "file size differs")
            else:
                result = _compare(stream, name, manifest)
            try:
                current = resolve_within(root, name).stat()
            except FileNotFoundError:
                return FileVerification(name, "unstable", "file disappeared during verification")
            # On Windows, path stat and handle fstat can disagree about ctime
            # even on an untouched file. Compare path identity, size and mtime;
            # compare the full change stamp only on the same handle.
            if (
                not os.path.samestat(before, current)
                or (before.st_size, before.st_mtime_ns) != (current.st_size, current.st_mtime_ns)
                or _stamp(before) != _stamp(os.fstat(stream.fileno()))
            ):
                return FileVerification(name, "unstable", "file changed during verification")
            return result
    except FileNotFoundError:
        return FileVerification(name, "missing", "recorded file is absent")
    except UnsafePathError:
        return FileVerification(name, "error", "expected a path relative to the shared tree")
    except ChunkEngineError:
        return FileVerification(name, "error", "could not read the recorded baseline")
    except (OSError, RuntimeError):
        return FileVerification(name, "error", "could not access file or baseline")
