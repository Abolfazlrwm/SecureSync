"""Temporary filesystem-backed implementation of the ``ChunkRepository`` port.

The SQLite-backed metadata store can replace this behind the same
port, so callers never need to change when that adapter is swapped
in. Each file's manifest is stored as one compact JSON document, keyed
by a hash of its resolved source path.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, NoReturn, cast

import structlog

from securesync.domain.chunk import (
    ChunkAlgorithm,
    ChunkCollection,
    ChunkHash,
    ChunkMetadata,
)
from securesync.domain.chunking import ChunkRepository
from securesync.infrastructure.chunking._atomic_write import atomic_write_bytes
from securesync.shared.exceptions import ChunkEngineError

logger = structlog.get_logger(__name__)


class FileChunkRepository(ChunkRepository):
    """Stores each file's chunk manifest as one JSON document on disk."""

    def __init__(self, storage_dir: Path) -> None:
        """Initialize the repository.

        Args:
            storage_dir: Directory manifests are written under. Created
                on first :meth:`save` if it doesn't already exist.
        """
        self._storage_dir = storage_dir

    def save(self, collection: ChunkCollection) -> None:
        """See :meth:`ChunkRepository.save`.

        Writes atomically (see
        :func:`~securesync.infrastructure.chunking._atomic_write.atomic_write_bytes`),
        so a crash or a concurrent :meth:`load` never observes a
        partially written manifest.

        Raises:
            ChunkEngineError: If the storage directory can't be created
                or the manifest can't be written.
        """
        manifest_path = self._manifest_path(collection.source_path)
        try:
            atomic_write_bytes(
                manifest_path,
                encode_manifest(collection_to_dict(collection)),
                temp_suffix="manifest",
            )
        except OSError as exc:
            raise ChunkEngineError(
                f"Failed to save chunk manifest for {collection.source_path}: {exc}"
            ) from exc
        logger.debug(
            "chunk_manifest_saved",
            source_path=str(collection.source_path),
            chunk_count=collection.chunk_count,
        )

    def load(self, source_path: Path) -> ChunkCollection | None:
        """See :meth:`ChunkRepository.load`.

        Raises:
            ChunkEngineError: If the manifest exists but can't be read
                or is not well-formed.
        """
        manifest_path = self._manifest_path(source_path)
        try:
            payload = decode_manifest(manifest_path.read_bytes())
            return collection_from_dict(payload)
        except FileNotFoundError:
            return None
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise ChunkEngineError(
                f"Failed to load chunk manifest for {source_path}: {exc}"
            ) from exc

    def discard(self, source_path: Path) -> None:
        """See :meth:`ChunkRepository.discard`.

        Raises:
            ChunkEngineError: If the manifest exists but can't be
                removed.
        """
        manifest_path = self._manifest_path(source_path)
        if not manifest_path.exists():
            return
        try:
            manifest_path.unlink()
        except OSError as exc:
            raise ChunkEngineError(
                f"Failed to discard chunk manifest for {source_path}: {exc}"
            ) from exc
        logger.debug("chunk_manifest_discarded", source_path=str(source_path))

    def _manifest_path(self, source_path: Path) -> Path:
        """Return the on-disk manifest path for ``source_path``.

        Keyed by a digest of the resolved (absolute, symlink-free)
        path so the same logical file always maps to the same manifest
        file regardless of how it was referenced (relative vs.
        absolute).
        """
        digest = hashlib.sha256(str(source_path.resolve()).encode("utf-8")).hexdigest()
        return self._storage_dir / f"{digest}.json"


def encode_manifest(payload: dict[str, Any]) -> bytes:
    """Encode a manifest dict as compact UTF-8 JSON.

    The bytes match what releases that used ``orjson.dumps`` wrote: no
    whitespace between tokens and non-ASCII text kept as UTF-8 instead
    of ``\\u`` escapes. NaN and infinities are refused because they are
    not JSON.
    """
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def decode_manifest(data: bytes) -> dict[str, Any]:
    """Decode a manifest written by :func:`encode_manifest` or an earlier release.

    The input must be UTF-8 without a byte-order mark and describe a
    JSON object. The non-standard ``NaN``/``Infinity`` tokens are
    refused, and nesting deeper than the interpreter's recursion limit
    is reported as malformed input rather than a ``RecursionError``.

    Raises:
        ValueError: If ``data`` is not such a document. The
            ``json.JSONDecodeError`` and ``UnicodeDecodeError`` raised
            for malformed input are ``ValueError`` subclasses too.
    """
    try:
        payload: object = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("chunk manifest is nested too deeply") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"chunk manifest must be a JSON object, not {type(payload).__name__}")
    return cast(dict[str, Any], payload)


def _reject_constant(token: str) -> NoReturn:
    raise ValueError(f"chunk manifest contains the non-JSON number {token}")


def collection_to_dict(collection: ChunkCollection) -> dict[str, Any]:
    """Serialize a `ChunkCollection` to a JSON/msgpack-safe dict.

    Public (not module-private) so
    :mod:`securesync.infrastructure.networking.tcp_manifest_exchange`
    can reuse it for network transport instead of duplicating this
    logic — see ``docs/adr/0021-manifest-exchange-protocol.md``.
    """
    return {
        "source_path": str(collection.source_path),
        "chunk_size": collection.chunk_size,
        "total_size": collection.total_size,
        "chunks": [_metadata_to_dict(chunk) for chunk in collection.chunks],
    }


def _metadata_to_dict(metadata: ChunkMetadata) -> dict[str, Any]:
    chunk_hash = metadata.chunk_hash
    return {
        "chunk_id": metadata.chunk_id,
        "index": metadata.index,
        "size": metadata.size,
        "offset": metadata.offset,
        "chunk_hash": (
            {"algorithm": chunk_hash.algorithm.value, "digest": chunk_hash.digest}
            if chunk_hash is not None
            else None
        ),
        "created_at": metadata.created_at.isoformat(),
    }


def collection_from_dict(payload: dict[str, Any]) -> ChunkCollection:
    """Deserialize a `ChunkCollection` from the dict shape `collection_to_dict` produces."""
    chunks_payload = cast(list[dict[str, Any]], payload["chunks"])
    return ChunkCollection(
        source_path=Path(cast(str, payload["source_path"])),
        chunk_size=cast(int, payload["chunk_size"]),
        total_size=cast(int, payload["total_size"]),
        chunks=tuple(_metadata_from_dict(item) for item in chunks_payload),
    )


def _metadata_from_dict(payload: dict[str, Any]) -> ChunkMetadata:
    hash_payload = cast(dict[str, Any] | None, payload["chunk_hash"])
    chunk_hash = (
        ChunkHash(
            algorithm=ChunkAlgorithm(hash_payload["algorithm"]),
            digest=cast(str, hash_payload["digest"]),
        )
        if hash_payload is not None
        else None
    )
    return ChunkMetadata(
        chunk_id=cast(str, payload["chunk_id"]),
        index=cast(int, payload["index"]),
        size=cast(int, payload["size"]),
        offset=cast(int, payload["offset"]),
        chunk_hash=chunk_hash,
        created_at=datetime.fromisoformat(cast(str, payload["created_at"])),
    )
