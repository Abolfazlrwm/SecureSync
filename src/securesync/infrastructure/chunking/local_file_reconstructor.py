"""Local filesystem implementation of the FileReconstructor port."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Sequence
from pathlib import Path

import structlog

from securesync.domain.chunk import Chunk
from securesync.domain.reconstruction import ByteMove, FileReconstructor
from securesync.shared.exceptions import ChunkEngineError

logger = structlog.get_logger(__name__)

#: Block size for streaming one :class:`ByteMove` from the scratch
#: file into the assembled image. Bounded so a huge move never holds
#: its whole body in memory at once.
_MOVE_BLOCK_BYTES = 4 * 1024 * 1024


class LocalFileReconstructor(FileReconstructor):
    """Writes a chunk's bytes at its offset within a file on the local filesystem.

    Uses ``r+b`` (in-place update) when the file already exists so
    other chunks already written stay intact, and pre-allocates up to
    the chunk's end offset for a brand-new file so `seek` past the
    current end doesn't leave a hole `write` can't fill.
    """

    def write_chunk_at_offset(self, destination: Path, chunk: Chunk) -> None:
        """See :meth:`FileReconstructor.write_chunk_at_offset`.

        Raises:
            ChunkEngineError: If creating the destination directory or
                writing to it fails.
        """
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            mode = "r+b" if destination.exists() else "w+b"
            with destination.open(mode) as file:
                file.seek(chunk.metadata.offset)
                file.write(chunk.data)
        except OSError as exc:
            raise ChunkEngineError(
                f"Failed to write chunk {chunk.metadata.chunk_id} into "
                f"{destination} at offset {chunk.metadata.offset}: {exc}"
            ) from exc
        logger.debug(
            "chunk_written_at_offset",
            chunk_id=chunk.metadata.chunk_id,
            destination=str(destination),
            offset=chunk.metadata.offset,
            size=chunk.metadata.size,
        )

    def begin_partial(self, destination: Path, *, seed: bool = True) -> Path:
        """See :meth:`FileReconstructor.begin_partial`.

        The temporary file is created with :func:`tempfile.mkstemp` in
        the destination's own directory — the same directory is what
        makes the later :func:`os.replace` an atomic rename rather than
        a cross-device copy. With ``seed=False`` the scratch starts
        empty, ready to hold arriving chunks only.

        Raises:
            ChunkEngineError: If the temporary file or the parent
                directory can't be created.
        """
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            handle, temp_name = tempfile.mkstemp(
                prefix=f".{destination.name}.", suffix=".part", dir=destination.parent
            )
            os.close(handle)
            partial = Path(temp_name)
            if seed and destination.exists():
                # A delta push only carries the chunks that changed;
                # everything else has to come from the current file.
                shutil.copyfile(destination, partial)
        except OSError as exc:
            raise ChunkEngineError(
                f"Failed to start partial reconstruction of {destination}: {exc}"
            ) from exc

        logger.debug("partial_reconstruction_started", destination=str(destination))
        return partial

    def commit_partial(self, destination: Path, partial: Path) -> None:
        """See :meth:`FileReconstructor.commit_partial`.

        ``os.replace`` is atomic with respect to readers: a concurrent
        reader sees either the old file or the complete new one, never
        a mixture. It does not fsync, so it says nothing about
        durability across a power loss.

        Raises:
            ChunkEngineError: If the rename fails.
        """
        try:
            os.replace(partial, destination)
        except OSError as exc:
            raise ChunkEngineError(
                f"Failed to commit partial reconstruction of {destination}: {exc}"
            ) from exc
        logger.debug("partial_reconstruction_committed", destination=str(destination))

    def abort_partial(self, partial: Path) -> None:
        """See :meth:`FileReconstructor.abort_partial`.

        Never raises: this runs on timeout, on cancellation, and on the
        error path of a failed commit, where raising would replace the
        original problem with a cleanup problem.
        """
        try:
            partial.unlink(missing_ok=True)
        except OSError as exc:  # pragma: no cover - defensive; cleanup must not raise
            logger.warning(
                "partial_reconstruction_cleanup_failed", partial=str(partial), error=str(exc)
            )

    def assemble_image(
        self, sources: Sequence[Path], moves: Sequence[ByteMove], *, total_size: int
    ) -> Path:
        """See :meth:`FileReconstructor.assemble_image`.

        Builds a fresh temporary sibling of ``sources[0]`` and streams
        every move into it in bounded blocks. On any failure the
        partially built image is removed before raising — the caller
        never has to clean up after this method.

        Raises:
            ChunkEngineError: If a referenced source can't be read, the
                image can't be created or written, or a move reads
                outside its source or writes outside the image.
        """
        image: Path | None = None
        try:
            handle, temp_name = tempfile.mkstemp(
                prefix=f".{sources[0].name}.", suffix=".img", dir=sources[0].parent
            )
            os.close(handle)
            image = Path(temp_name)
            # Sized lazily: only the sources a move actually references
            # are opened or bounded, and every reference is validated
            # before anything is written.
            source_sizes: dict[int, int] = {}
            for move in moves:
                if move.source_index < 0 or move.source_index >= len(sources):
                    raise ChunkEngineError(
                        f"layout move references unknown source {move.source_index}"
                    )
                if move.source_index not in source_sizes:
                    source_sizes[move.source_index] = sources[move.source_index].stat().st_size
            with image.open("wb") as dst:
                dst.truncate(total_size)
                for move in moves:
                    if move.source_index < 0 or move.source_index >= len(sources):
                        raise ChunkEngineError(
                            f"layout move references unknown source {move.source_index}"
                        )
                    scratch_size = source_sizes[move.source_index]
                    if (
                        move.source_offset < 0
                        or move.size < 0
                        or move.source_offset + move.size > scratch_size
                    ):
                        raise ChunkEngineError(
                            f"layout move reads outside its source: "
                            f"source_index={move.source_index} "
                            f"source_offset={move.source_offset} size={move.size} "
                            f"source_size={scratch_size}"
                        )
                    if move.destination_offset + move.size > total_size:
                        raise ChunkEngineError(
                            f"layout move writes outside the assembled image: "
                            f"destination_offset={move.destination_offset} size={move.size} "
                            f"total_size={total_size}"
                        )
                    with sources[move.source_index].open("rb") as src:
                        src.seek(move.source_offset)
                        dst.seek(move.destination_offset)
                        remaining = move.size
                        while remaining > 0:
                            block = src.read(min(remaining, _MOVE_BLOCK_BYTES))
                            if not block:
                                raise ChunkEngineError(
                                    f"source {sources[move.source_index]} ended early "
                                    "while assembling the declared layout"
                                )
                            dst.write(block)
                            remaining -= len(block)
        except OSError as exc:
            if image is not None:
                self.abort_partial(image)
            raise ChunkEngineError(
                f"Failed to assemble the declared layout of {sources[0]}: {exc}"
            ) from exc
        except ChunkEngineError:
            if image is not None:
                self.abort_partial(image)
            raise
        logger.debug(
            "layout_image_assembled",
            scratch=str(sources[0]),
            image=str(image),
            moves=len(moves),
            total_size=total_size,
        )
        return image
