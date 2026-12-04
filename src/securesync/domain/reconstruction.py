"""Domain port for reconstructing a file from downloaded chunks.

Deliberately separate from :class:`~securesync.domain.chunking.ChunkWriter`:
that port writes a chunk's bytes as its own standalone file (e.g. into
a chunk store), which is the wrong shape for what
:class:`~securesync.application.use_cases.sync_file.SyncFileUseCase`
needs — writing a downloaded chunk's bytes at its correct byte offset
*within* one reconstructed target file. See
``docs/adr/0022-file-synchronization-use-case.md``.

The ``*_partial`` methods model a file that is being assembled over
several messages from an untrusted peer. They exist so that a
half-finished file is never visible at its real path: bytes accumulate
in a sibling temporary file, and only a completed reconstruction is
moved into place, atomically, with a single rename. Without that, an
interrupted or hostile transfer leaves a truncated file at a name the
user believes is complete — and a reader (or the next sync) sees torn
content that was never a valid version of anything.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from securesync.domain.chunk import Chunk


@dataclass(frozen=True, slots=True)
class ByteMove:
    """One region of a source file to place into an assembled image.

    Attributes:
        source_index: Which entry of :meth:`FileReconstructor.assemble_image`'s
            ``sources`` the bytes come from — index ``0`` typically holds
            the freshly arrived chunks, index ``1`` the read-only bytes
            the receiver already had (ADR-0034).
        source_offset: Where the bytes live in that source file —
            either the position an arriving chunk was written to, or
            the position the receiver's baseline assigned the content
            now sitting there.
        destination_offset: Where the bytes belong in the assembled
            image — the position the sender's declared layout assigns
            them (ADR-0034).
        size: How many bytes to move. The source region must lie inside
            its source file; the destination region inside the image.
    """

    source_index: int
    source_offset: int
    destination_offset: int
    size: int


class FileReconstructor(ABC):
    """Writes downloaded chunks into their correct position in a target file."""

    @abstractmethod
    def write_chunk_at_offset(self, destination: Path, chunk: Chunk) -> None:
        """Write `chunk`'s bytes into `destination` at `chunk.metadata.offset`.

        Creates `destination` (and its parent directories) if it
        doesn't exist yet. Does not truncate or otherwise disturb any
        of `destination`'s existing bytes outside the range this
        chunk occupies.

        Args:
            destination: The file being reconstructed.
            chunk: The chunk to write, including its target offset.

        Raises:
            OSError: If `destination` can't be created or written to.
        """
        raise NotImplementedError

    @abstractmethod
    def begin_partial(self, destination: Path, *, seed: bool = True) -> Path:
        """Start assembling `destination` in a temporary sibling file.

        The temporary file is seeded with `destination`'s current bytes
        when it exists, so a partial (delta) transfer that only supplies
        the changed chunks still ends up with a complete file. Layout
        assemblies (ADR-0034) pass ``seed=False``: arriving chunks are
        written into an empty scratch and the held content is placed
        straight from the read-only destination, because overwriting a
        seeded scratch would destroy the very baseline bytes the
        placement pass needs to read.

        Args:
            destination: The file that will eventually be replaced.
            seed: Copy `destination`'s bytes into the scratch when it
                exists. Defaults to ``True`` for the legacy
                seed-and-overwrite assembly.

        Returns:
            The path of the temporary file, to pass to
            :meth:`write_chunk_at_offset` and later to
            :meth:`commit_partial` or :meth:`abort_partial`.

        Raises:
            OSError: If the parent directory or temporary file can't be created.
        """
        raise NotImplementedError

    @abstractmethod
    def commit_partial(self, destination: Path, partial: Path) -> None:
        """Atomically move `partial` into place as `destination`.

        Args:
            destination: The final path.
            partial: The temporary file produced by :meth:`begin_partial`.

        Raises:
            OSError: If the rename fails.
        """
        raise NotImplementedError

    @abstractmethod
    def abort_partial(self, partial: Path) -> None:
        """Discard `partial`, leaving `destination` exactly as it was.

        Must be safe to call when the file has already been removed —
        cleanup runs on timeout, on cancellation, and after a failed
        commit, and none of those may raise.

        Args:
            partial: The temporary file produced by :meth:`begin_partial`.
        """
        raise NotImplementedError

    @abstractmethod
    def assemble_image(
        self, sources: Sequence[Path], moves: Sequence[ByteMove], *, total_size: int
    ) -> Path:
        """Build the sender's declared layout into a new temporary file.

        A layout-aware delta transfer (ADR-0034) splits the evidence
        across two files: freshly arrived chunks in a scratch written
        at the sender's offsets, and the receiver's held content in a
        read-only source at its baseline offsets. The declared layout
        says where every chunk belongs. This method streams each
        :class:`ByteMove` — from whichever source its
        :attr:`ByteMove.source_index` names — into a fresh temporary
        sibling of ``sources[0]``, sized exactly ``total_size``, and
        returns its path. Sources are read-only; a mutation mid-copy
        shows up in the caller's hash verification, never in a silent
        commit. The caller verifies the assembled image (hashing every
        declared range) before committing it, and aborts the image and
        every scratch on failure.

        Args:
            sources: The files bytes may come from, in the order
                :attr:`ByteMove.source_index` refers to. Only sources
                a move references are opened or sized.
            moves: Every region to place, in any order — sources are
                read-only and the image is a different file, so moves
                stream in bounded blocks and run in any order.
            total_size: The assembled file's exact size in bytes.

        Returns:
            The path of the assembled temporary file, suitable for a
            later :meth:`commit_partial`.

        Raises:
            ChunkEngineError: If a referenced source can't be read, the
                image can't be created or written, or a move reads
                outside its source or writes outside the image.
        """
        raise NotImplementedError
