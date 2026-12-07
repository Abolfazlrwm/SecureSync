"""Use case: autonomously receive and reconstruct files pushed by peers.

ADR-0025 disclosed a real gap: `SyncFileUseCase.push` sends
chunks over `TransferTransport.send_chunk`, but nothing on the
receiving side ever turned arriving chunks into a reconstructed file
-- `pull` doesn't have this problem because it uses
`ManifestExchangeTransport.request_chunks`, a genuine request/response
exchange, but a `push` is unsolicited by definition.

`ReceivePushedFilesUseCase` is that missing piece: it runs for the
lifetime of the application, draining
`TransferTransport.receive_pushes()` and writing each arriving chunk
into its correct position in the target file via `FileReconstructor`.
See ``docs/adr/0026-push-receiver.md``.

A push is unsolicited, so *everything* about it is chosen by the
sender and must be treated as hostile input:

* ``relative_path`` is resolved through
  :func:`~securesync.shared.safe_path.resolve_within`, which guarantees
  the write target stays inside the sync root.
* each chunk's bytes are hashed and compared against the digest the
  sender declared before anything is written, so a peer cannot store
  content that does not match the hash it promised.
* ``offset``, ``size`` and ``total_chunks`` are bounded, so a peer
  cannot make this device allocate an arbitrarily large sparse file or
  hold an unbounded per-file bookkeeping structure.
* bytes accumulate in a temporary file that is renamed into place only
  once every expected chunk has arrived, so an interrupted transfer
  never leaves a truncated file at a name that looks complete.
* a chunk that fails any of the above is dropped and logged; it never
  ends the loop, which would let any peer deny receipt to all others.

See ``docs/adr/0027-security-audit-and-hardening.md``.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol

import structlog

from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.domain.chunk import ChunkCollection
from securesync.domain.chunking import ChunkHasher, ChunkRepository
from securesync.domain.conflict import VersionVector
from securesync.domain.manifest_exchange import AnnouncedLayout, AnnouncedLayoutStore
from securesync.domain.metadata import FileMetadata, MetadataRepository
from securesync.domain.reconstruction import ByteMove, FileReconstructor
from securesync.domain.transfer import IncomingPush, ParkedPartial, TransferTransport
from securesync.shared.exceptions import ChunkEngineError, SecureSyncError
from securesync.shared.safe_path import UnsafePathError, resolve_within

if TYPE_CHECKING:
    from securesync.infrastructure.chunking.partial_transfer_registry import (
        PartialTransferRegistry,
    )

logger = structlog.get_logger(__name__)

_MIB: Final = 1024 * 1024


class PushRejectedError(SecureSyncError, ValueError):
    """Raised when an arriving push is malformed, unverifiable, or out of bounds."""


class ManifestBuilder(Protocol):
    """Callable that rebuilds a file's chunk manifest from its bytes on disk."""

    async def __call__(self, path: Path) -> ChunkCollection: ...


@dataclass(frozen=True, slots=True)
class PushLimits:
    """Resource ceilings applied to every arriving push.

    Every field bounds something a peer otherwise controls. Defaults are
    sized for ordinary use (4 MiB chunks, files far below 64 GiB) and
    are deliberately generous; they exist to stop unbounded allocation,
    not to be tight.

    Attributes:
        max_chunk_size: Largest accepted ``size`` for one chunk. A
            chunk's bytes are held in memory while being verified, so
            this is the per-message memory ceiling.
        max_file_size: Largest accepted ``offset + size``. Bounds how
            far a peer can make a file grow with sparse writes.
        max_total_chunks: Largest accepted ``total_chunks``. Bounds the
            per-file bookkeeping a peer can force.
        max_pending_files: How many files may be partially assembled at
            once. Bounds total temporary-file usage across files.
        partial_timeout_seconds: How long a partially assembled file may
            sit without progress before its temporary file is discarded.
        sweep_interval_seconds: How often expired partial files are swept.
    """

    max_chunk_size: int = 64 * _MIB
    max_file_size: int = 64 * 1024 * _MIB
    max_total_chunks: int = 100_000
    max_pending_files: int = 64
    partial_timeout_seconds: float = 300.0
    sweep_interval_seconds: float = 30.0


@dataclass
class _PendingFile:
    """Assembly state for one file's in-flight push.

    Attributes:
        partial: The temporary file bytes are written into, renamed to
            the real path only once the file is complete.
        received_indices: Chunk indices seen so far. A set rather than
            a counter so a resent (duplicate) chunk cannot make the
            receiver believe it has more chunks than it does and commit
            a file with a hole in it.
        version_vector: Merged sender version vectors, if any arrived.
        last_activity: ``time.monotonic()`` of the last accepted chunk,
            used to expire abandoned transfers.
        fingerprint: The manifest fingerprint the push declared
            (ADR-0032), or ``None`` for a legacy push. Populated only
            for resumable assemblies — everything else in the resume
            group below is meaningless without it.
        attempt_id: The ``push_id`` of the attempt currently being
            counted, or ``None`` between attempts (fresh or restored).
        attempt_arrivals: Chunks arrived within the current attempt,
            duplicates included. Finalization counts arrivals per
            attempt so a retry that sends a filtered subset finalizes
            on its own declaration, not on the union of everything
            ever received.
        dest_mtime_ns: The destination's ``st_mtime_ns`` when the
            partial was seeded, or ``None`` if it didn't exist — the
            finalize-time guard's baseline.
        dest_size: The destination's size when the partial was seeded;
            only meaningful alongside ``dest_mtime_ns``.
        layout: The announced layout this assembly is being placed
            against (ADR-0034), or ``None`` for the legacy
            seed-and-overwrite assembly. Looked up when the first
            chunk of a fingerprinted push arrives; a layout-mode
            assembly finalizes by re-placing every declared chunk and
            verifying the whole image, not by trusting the seed's
            offsets.
    """

    partial: Path
    received_indices: set[int] = field(default_factory=set)
    version_vector: VersionVector | None = None
    last_activity: float = field(default_factory=time.monotonic)
    fingerprint: str | None = None
    attempt_id: str | None = None
    attempt_arrivals: int = 0
    dest_mtime_ns: int | None = None
    dest_size: int | None = None
    layout: AnnouncedLayout | None = None


class ReceivePushedFilesUseCase:
    """Drains unsolicited pushes and reconstructs each file as it completes.

    Stateful across the lifetime of `run_forever`: tracks, per
    relative_path, how many of the expected chunks have arrived so far
    (`_pending`), since a push's chunks can interleave with another
    file's if two peers push concurrently. A relative_path is
    considered complete — and its `FileMetadata` is saved — once
    every chunk the sender declared has arrived and been verified.
    """

    def __init__(
        self,
        transport: TransferTransport,
        sync_root: Path,
        file_reconstructor: FileReconstructor,
        metadata_repo: MetadataRepository,
        own_device_id: str,
        hasher: ChunkHasher,
        limits: PushLimits | None = None,
        chunk_repository: ChunkRepository | None = None,
        manifest_builder: ManifestBuilder | None = None,
        received_files: RecentlyReceivedFiles | None = None,
        partial_registry: PartialTransferRegistry | None = None,
        announced_layouts: AnnouncedLayoutStore | None = None,
    ) -> None:
        """Initialize the use case.

        Args:
            transport: Drained via `receive_pushes()` for incoming chunks.
            sync_root: This device's sync directory — chunks are
                reconstructed at `sync_root / relative_path`, after
                that path is validated to stay inside `sync_root`
                (see `shared.safe_path`).
            file_reconstructor: Writes each chunk at its byte offset
                within the target file, and owns the temporary-file
                lifecycle that makes a completed push appear atomically.
            metadata_repo: Updated with a new `FileMetadata` once a
                file's chunks have all arrived.
            own_device_id: Used to build a fallback version vector
                when the sender didn't provide one (legacy senders,
                per ADR-0024's existing fallback pattern).
            hasher: Computes each chunk's digest so the received bytes
                can be checked against the digest the sender declared.
            limits: Resource ceilings for arriving pushes. Defaults to
                :class:`PushLimits`.
            chunk_repository: Where each completed file's chunk manifest
                is recorded as this device's baseline. Without it (and
                `manifest_builder`), this device serves an empty manifest
                to future peers and every push to it re-sends the whole
                file instead of a delta.
            manifest_builder: Rebuilds a completed file's manifest by
                hashing the bytes actually on disk, so the baseline
                matches reality even if the sender's chunk layout
                shifted. Required together with `chunk_repository`.
            received_files: Registry marking every path this use case
                writes, so the local filesystem watcher can tell its
                own echo apart from a user's edit (see
                ``application/received_file_registry``). Optional only
                for deployments that run no watcher.
            partial_registry: Optional persistence for parked partial
                transfers (ADR-0032). When set, pushes that carry a
                manifest fingerprint and push id resume a previously
                interrupted assembly instead of starting over —
                duplicate chunks are acknowledged without being
                rewritten, progress survives timeouts and daemon
                restarts, and the manifest exchange can report the
                parked progress to the file's sender so it re-sends
                only the missing chunks. ``None`` restores the exact
                pre-0032 behaviour for every push.
            announced_layouts: Optional store of the chunk layouts
                peers announce before pushing (ADR-0034). When set, a
                fingerprinted push whose fingerprint matches an
                announced layout is assembled against that layout:
                omitted chunks' bytes are re-placed from the seeded
                copy at the positions the sender declared, and the
                assembled image is verified hash-for-hash before it
                may commit. ``None`` — or a lookup miss — falls back
                to the pre-0034 assembly, which is correct only for
                pushes that omitted chunks whose bytes sit at
                unchanged offsets.
        """
        self._transport = transport
        self._sync_root = sync_root
        self._file_reconstructor = file_reconstructor
        self._metadata_repo = metadata_repo
        self._own_device_id = own_device_id
        self._hasher = hasher
        self._limits = limits or PushLimits()
        self._chunk_repository = chunk_repository
        self._manifest_builder = manifest_builder
        self._received_files = received_files
        self._registry = partial_registry
        self._announced_layouts = announced_layouts
        self._pending: dict[str, _PendingFile] = {}

    async def run_forever(self) -> None:
        """Drain incoming pushes and reconstruct each file as it completes.

        Runs until the surrounding task is cancelled (the normal way
        every background loop in this application is stopped — see
        `main.py`'s `bootstrap`). Never returns on its own.

        A single malformed or hostile message is logged and dropped; it
        never ends the loop. Everything arriving here is peer-supplied,
        so letting one bad message raise would hand any peer a
        permanent denial of service against this device's ability to
        receive from *all* peers.

        On cancellation, every partially assembled file is discarded:
        nothing half-written is left behind for the next run to
        mistake for real content. The one exception is resumable
        assemblies (ADR-0032): a fingerprinted partial is *parked* —
        its bytes and bookkeeping stay on disk, and the next run
        restores them so the sender's next attempt continues instead
        of restarting.
        """
        self._restore_parked()
        sweeper = asyncio.create_task(self._sweep_expired_partials())
        try:
            async for incoming in self._transport.receive_pushes():
                try:
                    await self._handle_push(incoming)
                except (
                    UnsafePathError,
                    PushRejectedError,
                    ChunkEngineError,
                    OSError,
                    ValueError,
                    KeyError,
                ) as exc:
                    logger.warning(
                        "push_rejected",
                        relative_path=incoming.relative_path,
                        error=str(exc),
                        error_type=type(exc).__name__,
                    )
        finally:
            sweeper.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sweeper
            self._abort_all_partials()

    async def _handle_push(self, incoming: IncomingPush) -> None:
        """Verify one arriving chunk, write it, and finalize its file when complete.

        Raises:
            UnsafePathError: If `incoming.relative_path` would resolve
                outside the sync root. Raised before anything is written.
            PushRejectedError: If the chunk is out of bounds or its
                bytes don't match its declared digest. Raised before
                anything is written.
        """
        # The one place a peer-supplied name becomes a local path.
        # Validated rather than joined: `sync_root / relative_path`
        # alone lets a peer choose any writable location on this
        # machine (see `shared.safe_path`).
        destination = resolve_within(self._sync_root, incoming.relative_path)
        self._validate(incoming)

        resumable = self._is_resumable(incoming)
        pending = self._pending.get(incoming.relative_path)

        # A pending assembly belongs to exactly one mode — fingerprinted
        # (resumable) or legacy. An arriving push of the other mode, or
        # a fingerprinted push describing a different layout of the
        # file (the sender changed it between attempts), resets the
        # assembly: neither mode's completeness rule is safe against a
        # bookkeeping structure the other mode built.
        if pending is not None and not self._belongs_to(pending, incoming, resumable):
            self._discard_partial(incoming.relative_path, pending)
            pending = None

        if pending is None:
            if len(self._pending) >= self._limits.max_pending_files:
                raise PushRejectedError(
                    f"too many files partially received ({len(self._pending)}); "
                    "refusing to start another"
                )
            # Record BEFORE any bytes land: the moment the partial file
            # is committed (renamed onto the destination) the watcher
            # fires, and it can outrun the metadata save below. The
            # suppression must already be in place by then.
            if self._received_files is not None:
                self._received_files.record(incoming.relative_path)
            # ADR-0034: bind the assembly to the layout the sender
            # announced for this fingerprint, if it announced one —
            # BEFORE the scratch exists, because a layout-mode assembly
            # writes arriving chunks into an *unseeded* scratch and
            # places held content straight from the read-only
            # destination at finalize time. A miss here means the
            # announcement expired or was never made, and the push
            # falls back to the legacy seed-and-overwrite assembly —
            # correct only when the sender's omitted chunks sit at
            # unchanged offsets, which the sender's own ack-gated
            # filtering is responsible for.
            layout: AnnouncedLayout | None = None
            if resumable and self._announced_layouts is not None:
                layout = self._announced_layouts.lookup(
                    incoming.relative_path, incoming.manifest_fingerprint or ""
                )
                if layout is not None:
                    logger.debug(
                        "push_layout_bound",
                        relative_path=incoming.relative_path,
                        entries=layout.collection.chunk_count,
                    )
            if incoming.chunk.metadata.size == 0 and not (
                layout is not None
                and not layout.collection.chunks
                and layout.collection.total_size == 0
                and incoming.total_chunks == 1
                and incoming.chunk.metadata.index == 0
                and incoming.chunk.metadata.offset == 0
            ):
                raise PushRejectedError("Empty-file frame requires its acknowledged empty layout")
            pending = self._begin_assembly(incoming, destination, resumable, layout=layout)
            self._pending[incoming.relative_path] = pending

        pending.last_activity = time.monotonic()
        if resumable:
            # ADR-0032: count arrivals within the current attempt. A new
            # push_id (or the first chunk after a restore) starts a
            # fresh count; the attempt's declared total is what the
            # completion check below compares against, so a retry that
            # re-sends a filtered subset completes on its own terms.
            if pending.attempt_id != incoming.push_id:
                pending.attempt_id = incoming.push_id
                pending.attempt_arrivals = 0
            pending.attempt_arrivals += 1
            if incoming.chunk.metadata.index in pending.received_indices:
                # Already hold these bytes from an earlier attempt —
                # acknowledge without rewriting. This is what makes a
                # retry cheap on the receiver's disk, and it is safe
                # under a matching fingerprint: the layout is fixed,
                # so the same index means the same content digest,
                # which was verified when first written.
                logger.debug(
                    "push_chunk_duplicate_skipped",
                    relative_path=incoming.relative_path,
                    index=incoming.chunk.metadata.index,
                )
            else:
                self._write(pending, incoming)
            self._persist_partial(incoming.relative_path, pending)
        else:
            self._write(pending, incoming)
        if incoming.version_vector is not None:
            pending.version_vector = (
                incoming.version_vector
                if pending.version_vector is None
                else pending.version_vector.merge(incoming.version_vector)
            )

        logger.debug(
            "push_chunk_received",
            relative_path=incoming.relative_path,
            progress=f"{len(pending.received_indices)}/{incoming.total_chunks}",
        )

        if self._attempt_complete(pending, incoming, resumable):
            await self._finalize(incoming.relative_path, destination, pending)

    def _is_resumable(self, incoming: IncomingPush) -> bool:
        """Whether this push participates in resumable transfers (ADR-0032).

        Requires a manifest fingerprint *and* a push id (the receiver
        reasons about attempts, so one without the other is not enough
        to resume safely), and the receiver itself must have a
        registry or layout support wired. An in-flight layout must be applied
        even when persistence across restarts is disabled.
        """
        return (
            incoming.manifest_fingerprint is not None
            and incoming.push_id is not None
            and (self._registry is not None or self._announced_layouts is not None)
        )

    def _belongs_to(self, pending: _PendingFile, incoming: IncomingPush, resumable: bool) -> bool:
        """Whether `pending` may accept `incoming` without being reset.

        True only when both sides are in the same mode and — for
        fingerprinted pushes — the arriving fingerprint matches the
        one the assembly was started (or last resumed) under.
        """
        if resumable:
            return (
                pending.fingerprint is not None
                and pending.fingerprint == incoming.manifest_fingerprint
            )
        return pending.fingerprint is None

    def _begin_assembly(
        self,
        incoming: IncomingPush,
        destination: Path,
        resumable: bool,
        *,
        layout: AnnouncedLayout | None = None,
    ) -> _PendingFile:
        """Start a new partial assembly, resumable or legacy.

        A layout-mode assembly (``layout`` set) leaves the scratch
        unseeded: held content is placed from the destination itself at
        finalize time, so seeding it would only produce bytes that the
        arriving chunks then overwrite — destroying the baseline
        regions the placement pass reads.
        """
        if not resumable:
            return _PendingFile(partial=self._file_reconstructor.begin_partial(destination))
        # Capture the destination's stat fingerprint before the seed
        # copy: the finalize-time guard compares against this, refusing
        # a commit if a concurrent pull or local edit landed on the
        # destination while the transfer was in flight (ADR-0032).
        dest_stat = _stat_fingerprint(destination)
        pending = _PendingFile(
            partial=self._file_reconstructor.begin_partial(destination, seed=layout is None),
            fingerprint=incoming.manifest_fingerprint,
            dest_mtime_ns=dest_stat[0] if dest_stat else None,
            dest_size=dest_stat[1] if dest_stat else None,
            layout=layout,
        )
        self._persist_partial(incoming.relative_path, pending)
        return pending

    def _write(self, pending: _PendingFile, incoming: IncomingPush) -> None:
        """Write one verified chunk into the assembly's partial file."""
        self._file_reconstructor.write_chunk_at_offset(pending.partial, incoming.chunk)
        pending.received_indices.add(incoming.chunk.metadata.index)

    @staticmethod
    def _attempt_complete(pending: _PendingFile, incoming: IncomingPush, resumable: bool) -> bool:
        """Whether the assembling file is complete.

        Legacy pushes finalize on the union of received indices versus
        the declared total (the pre-0032 rule). Resumable pushes
        finalize on the *current attempt's* arrivals versus its total —
        the union is necessarily covered when the attempt is, and an
        attempt whose chunks were filtered against a parked partial
        would otherwise never reach a union-sized total.
        """
        if resumable:
            return pending.attempt_arrivals >= incoming.total_chunks
        return len(pending.received_indices) >= incoming.total_chunks

    def _validate(self, incoming: IncomingPush) -> None:
        """Reject a push that is out of bounds or whose bytes don't match its digest.

        The digest check is the one that matters most: without it the
        declared ``chunk_hash`` is decoration, and a peer can store
        whatever bytes it likes while the manifest other peers fetch
        describes something else entirely.

        Raises:
            PushRejectedError: If any bound is exceeded or the digest
                doesn't match.
        """
        metadata = incoming.chunk.metadata

        if incoming.total_chunks < 1:
            raise PushRejectedError(f"total_chunks must be >= 1, got {incoming.total_chunks}")
        if incoming.total_chunks > self._limits.max_total_chunks:
            raise PushRejectedError(
                f"total_chunks {incoming.total_chunks} exceeds limit "
                f"{self._limits.max_total_chunks}"
            )
        if metadata.size > self._limits.max_chunk_size:
            raise PushRejectedError(
                f"chunk size {metadata.size} exceeds limit {self._limits.max_chunk_size}"
            )
        if metadata.offset + metadata.size > self._limits.max_file_size:
            raise PushRejectedError(
                f"chunk at offset {metadata.offset} would grow the file past "
                f"{self._limits.max_file_size} bytes"
            )

        declared = metadata.chunk_hash
        if declared is None:
            raise PushRejectedError(
                "chunk declares no hash; refusing to store unverifiable content"
            )
        actual = self._hasher.hash(incoming.chunk.data)
        if actual.algorithm != declared.algorithm or actual.digest != declared.digest:
            raise PushRejectedError(
                f"chunk hash mismatch for {incoming.relative_path!r}: "
                f"declared {declared}, computed {actual}"
            )

    async def _finalize(self, relative_path: str, destination: Path, pending: _PendingFile) -> None:
        """Commit the assembled file atomically, then record its metadata and baseline.

        A push for a locally tombstoned file is refused (ADR-0028):
        this device has recorded that the file was deleted, and the
        arriving content's version vector does not prove it is newer
        than that deletion. Committing it would resurrect the file
        behind the tombstone's back — the deletion would be lost on
        this device while every other peer still honors it. Content
        whose vector strictly dominates the tombstone (an edit made
        causally *after* the delete) is accepted, and the tombstone is
        cleared by the metadata save below.
        """
        existing = await self._metadata_repo.get_file_metadata(relative_path)
        if (
            existing is not None
            and existing.is_deleted
            and not self._beats_tombstone(pending.version_vector, existing.version_vector)
        ):
            self._discard_partial(relative_path, pending)
            logger.warning(
                "push_refused_tombstoned_file",
                relative_path=relative_path,
                incoming_version=(
                    pending.version_vector.counters if pending.version_vector else None
                ),
                tombstone_version=existing.version_vector.counters,
            )
            return

        if pending.fingerprint is not None and not self._destination_unchanged(
            pending, destination
        ):
            # The destination changed since this partial was seeded — a
            # concurrent pull or a local edit landed while the push was
            # in flight. Committing would interleave the two versions'
            # bytes, so refuse; the sync loop reconciles on its next
            # pass, against whichever version is now current.
            self._discard_partial(relative_path, pending)
            logger.warning(
                "push_refused_destination_changed",
                relative_path=relative_path,
                seed_mtime_ns=pending.dest_mtime_ns,
            )
            return

        if pending.layout is not None:
            # ADR-0034: the sender's layout says where every chunk
            # belongs. Re-place the omitted chunks' bytes from the
            # seeded copy, assemble the declared image, and verify it
            # hash-for-hash. Only a fully verified image may commit —
            # the legacy path's trust in the seed's offsets is exactly
            # what a layout-mode assembly must not rely on.
            image = self._assemble_layout_image(relative_path, destination, pending)
            if image is None:
                return  # refused and discarded inside; destination untouched
            self._file_reconstructor.commit_partial(destination, image)
            self._file_reconstructor.abort_partial(pending.partial)
        else:
            self._file_reconstructor.commit_partial(destination, pending.partial)
        self._pending.pop(relative_path, None)
        if self._registry is not None and pending.fingerprint is not None:
            self._registry.clear(relative_path)
        if self._announced_layouts is not None and pending.fingerprint is not None:
            self._announced_layouts.clear(relative_path, pending.fingerprint)

        version = pending.version_vector
        if version is None:
            # No version vector arrived with any chunk (legacy sender)
            # -- fall back to bumping our own counter, the same
            # fallback ADR-0024 already established for this exact
            # situation.
            base = existing.version_vector if existing is not None else VersionVector()
            version = base.increment(self._own_device_id)
        elif existing is not None:
            version = version.merge(existing.version_vector)

        await self._metadata_repo.save_file_metadata(
            FileMetadata(
                file_path=relative_path,
                version_vector=version,
                last_modified=datetime.now(UTC),
            )
        )
        if self._received_files is not None:
            # Also re-record at finalize: a slow transfer can outlive the
            # window recorded at the first chunk, and the rename below
            # is what the watcher actually notices.
            self._received_files.record(relative_path)

        # Record the completed file as this device's chunk baseline,
        # rebuilt from the bytes actually on disk so it stays true
        # even if the sender's chunk layout shifted between versions.
        # Without this, this device advertises an empty manifest and
        # every future push to it re-sends the whole file.
        if self._chunk_repository is not None and self._manifest_builder is not None:
            try:
                manifest = await self._manifest_builder(destination)
                await asyncio.to_thread(self._chunk_repository.save, manifest)
            except (ChunkEngineError, OSError) as exc:
                # The file itself is already committed; a missing or
                # stale baseline only costs the next delta some
                # redundant transfers, never a wrong file.
                logger.warning(
                    "push_baseline_save_failed",
                    relative_path=relative_path,
                    error=str(exc),
                )

        logger.info("push_received_and_reconstructed", relative_path=relative_path)

    def _assemble_layout_image(
        self, relative_path: str, destination: Path, pending: _PendingFile
    ) -> Path | None:
        """Build and verify the sender's declared image from the scratch partial.

        Returns the verified image's path, or ``None`` after refusing:
        every refusal path discards the assembly (the partial's bytes
        cannot be trusted for a later attempt under this layout) and
        leaves the destination untouched — a layout-mode commit that
        cannot prove itself correct must never fall back to trusting
        the seed.

        Raises:
            Nothing: every failure is logged and answered with
            ``None``; the push loop treats rejections as
            non-fatal by design.
        """
        layout = pending.layout
        if layout is None:  # pragma: no cover - callers guarantee a layout
            return None
        collection = layout.collection
        baseline = self._baseline_offsets(relative_path)
        # Two evidence sources: arriving chunks live in the unseeded
        # scratch at the sender's offsets; held content lives in the
        # read-only destination at its baseline offsets. Reading the
        # held content from the destination itself — never from an
        # overwritten scratch — is what keeps the placement inputs
        # pristine; any mutation of the destination mid-assembly is
        # caught by the finalize-time guard and the hash verification.
        sources = [pending.partial, destination]
        moves: list[ByteMove] = []
        for entry in collection.chunks:
            if entry.index in pending.received_indices:
                # Arrived and hash-verified on the wire, written at the
                # declared offset in the scratch.
                moves.append(
                    ByteMove(
                        source_index=0,
                        source_offset=entry.offset,
                        destination_offset=entry.offset,
                        size=entry.size,
                    )
                )
                continue
            digest = entry.chunk_hash.digest if entry.chunk_hash is not None else None
            source_offset = baseline.get(digest) if digest is not None else None
            if source_offset is None:
                # The sender omitted this chunk believing we hold its
                # bytes; we do not — baseline drift, an expired
                # announcement racing a baseline rebuild, or a hostile
                # sender. Committing without those bytes would be a
                # hole or stale content; refuse instead.
                logger.warning(
                    "push_refused_layout_entry_unplaceable",
                    relative_path=relative_path,
                    index=entry.index,
                    digest=digest,
                )
                self._discard_partial(relative_path, pending)
                return None
            moves.append(
                ByteMove(
                    source_index=1,
                    source_offset=source_offset,
                    destination_offset=entry.offset,
                    size=entry.size,
                )
            )
        try:
            image = self._file_reconstructor.assemble_image(
                sources, moves, total_size=collection.total_size
            )
        except ChunkEngineError as exc:
            logger.warning(
                "push_refused_layout_assembly_failed",
                relative_path=relative_path,
                error=str(exc),
            )
            self._discard_partial(relative_path, pending)
            return None
        if not self._verify_layout_image(image, collection, pending):
            self._file_reconstructor.abort_partial(image)
            self._discard_partial(relative_path, pending)
            return None
        return image

    def _verify_layout_image(
        self, image: Path, collection: ChunkCollection, pending: _PendingFile
    ) -> bool:
        """Hash every declared range of the assembled image against the layout.

        This is the step that makes the whole mechanism fail-closed:
        placement logic, seed staleness, a concurrent edit that slipped
        past the mtime guard, or a hostile sender whose layout doesn't
        describe its own bytes all end here. ``True`` means the image
        provably matches every digest the sender declared.
        """
        for entry in collection.chunks:
            declared = entry.chunk_hash
            if declared is None:  # pragma: no cover - announcements are validated
                return False
            try:
                with image.open("rb") as file:
                    file.seek(entry.offset)
                    data = file.read(entry.size)
            except OSError as exc:
                logger.warning(
                    "push_refused_layout_unreadable",
                    relative_path=pending.partial.name,
                    error=str(exc),
                )
                return False
            actual = self._hasher.hash(data)
            if len(data) != entry.size or actual.digest != declared.digest:
                logger.warning(
                    "push_refused_layout_verification_failed",
                    relative_path=pending.partial.name,
                    index=entry.index,
                    expected_digest=declared.digest,
                    actual_digest=actual.digest,
                    bytes_read=len(data),
                )
                return False
        return True

    def _baseline_offsets(self, relative_path: str) -> dict[str, int]:
        """Map the device's recorded content digests for a file to their offsets.

        The placement source: a chunk the sender omitted is copied from
        the position this device's own baseline assigns its digest.
        A missing or unloadable baseline maps nothing, which makes
        every omitted chunk unplaceable — the safe answer.
        """
        if self._chunk_repository is None:
            return {}
        try:
            baseline = self._chunk_repository.load(self._sync_root / relative_path)
        except ChunkEngineError as exc:
            logger.warning(
                "push_layout_baseline_unreadable",
                relative_path=relative_path,
                error=str(exc),
            )
            return {}
        if baseline is None:
            return {}
        offsets: dict[str, int] = {}
        for chunk in baseline.chunks:
            if chunk.chunk_hash is None:
                continue
            offsets.setdefault(chunk.chunk_hash.digest, chunk.offset)
        return offsets

    @staticmethod
    def _beats_tombstone(incoming: VersionVector | None, tombstone: VersionVector) -> bool:
        """Whether arriving content is causally newer than a local tombstone.

        Strictly dominates: an edit made after the delete was seen.
        Equal or concurrent (and ``None``, i.e. a sender that sent no
        vector at all) does not beat the tombstone — a deletion is
        only overridden by proof of newer work, never by ambiguity.
        """
        if incoming is None:
            return False
        return tombstone <= incoming and incoming != tombstone

    async def _sweep_expired_partials(self) -> None:
        """Periodically discard stalled legacy assemblies and expired parked ones."""
        while True:
            await asyncio.sleep(self._limits.sweep_interval_seconds)
            self._abort_expired_partials()
            if self._announced_layouts is not None:
                # ADR-0034: an announcement whose push never arrived
                # (or arrived while the sweep was asleep) ages out on
                # the same cadence, so abandoned layouts cannot
                # accumulate.
                self._announced_layouts.expire()

    def _abort_expired_partials(self) -> None:
        """Discard legacy assemblies that stalled within the timeout.

        Only legacy assemblies age out here: a resumable (fingerprinted)
        assembly is persisted on every accepted chunk, so idleness costs
        nothing — its progress stays parked for the sender's next
        attempt, within the registry's own, much longer retention
        window.
        """
        now = time.monotonic()
        expired = [
            relative_path
            for relative_path, pending in self._pending.items()
            if (pending.fingerprint is None or self._registry is None)
            and now - pending.last_activity > self._limits.partial_timeout_seconds
        ]
        for relative_path in expired:
            pending = self._pending.pop(relative_path)
            self._file_reconstructor.abort_partial(pending.partial)
            logger.warning(
                "partial_push_timed_out",
                relative_path=relative_path,
                chunks_received=len(pending.received_indices),
            )
        if self._registry is not None:
            for parked in self._registry.expired():
                stale = self._pending.pop(parked.relative_path, None)
                if stale is not None:
                    self._file_reconstructor.abort_partial(stale.partial)
                else:
                    with contextlib.suppress(OSError):
                        Path(parked.partial_path).unlink(missing_ok=True)
                self._registry.clear(parked.relative_path)
                logger.warning(
                    "partial_transfer_expired",
                    relative_path=parked.relative_path,
                    chunks_received=len(parked.indices),
                )

    def _abort_all_partials(self) -> None:
        """Discard legacy assemblies and park resumable ones (shutdown path)."""
        for relative_path, pending in self._pending.items():
            if pending.fingerprint is None or self._registry is None:
                self._file_reconstructor.abort_partial(pending.partial)
                logger.warning(
                    "partial_push_abandoned",
                    relative_path=relative_path,
                    chunks_received=len(pending.received_indices),
                )
            else:
                # ADR-0032: the assembly's bookkeeping is persisted on
                # every accepted chunk, so there is nothing left to do
                # but leave the partial file alone — the next run
                # restores it and the sender's next attempt continues.
                logger.info(
                    "partial_transfer_parked",
                    relative_path=relative_path,
                    chunks_received=len(pending.received_indices),
                )
        self._pending.clear()

    def _discard_partial(self, relative_path: str, pending: _PendingFile) -> None:
        """Drop an assembly and its parked record, if any."""
        self._pending.pop(relative_path, None)
        self._file_reconstructor.abort_partial(pending.partial)
        if self._registry is not None and pending.fingerprint is not None:
            self._registry.clear(relative_path)
        if self._announced_layouts is not None and pending.fingerprint is not None:
            self._announced_layouts.clear(relative_path, pending.fingerprint)

    def _persist_partial(self, relative_path: str, pending: _PendingFile) -> None:
        """Snapshot a resumable assembly into the registry, best-effort.

        Called on every accepted chunk of a fingerprinted push: the
        record must be as fresh as the bytes, or the crash that
        interrupts the transfer also undoes its bookkeeping. A registry
        write failure only degrades this transfer to non-resumable.
        """
        if self._registry is None or pending.fingerprint is None:
            return
        try:
            partial_size = pending.partial.stat().st_size
        except OSError:
            partial_size = 0
        self._registry.record(
            ParkedPartial(
                relative_path=relative_path,
                fingerprint=pending.fingerprint,
                partial_path=str(pending.partial),
                partial_size=partial_size,
                indices=tuple(sorted(pending.received_indices)),
                version_counters=(
                    dict(pending.version_vector.counters) if pending.version_vector else None
                ),
                dest_mtime_ns=pending.dest_mtime_ns,
                dest_size=pending.dest_size,
                updated_at=time.time(),
                layout_assembled=pending.layout is not None,
            )
        )

    def _restore_parked(self) -> None:
        """Reopen the assemblies a previous run parked (ADR-0032).

        Every record is re-validated before it becomes live state: the
        relative path must still resolve inside the sync root, and the
        partial file must still exist at its recorded size (a partial
        that vanished or was truncated underneath us is discarded, not
        resumed — resuming from bytes we cannot vouch for is worse
        than restarting). Records beyond `max_pending_files` are
        dropped too, so restoring can never exceed the same bound a
        live session enforces.
        """
        if self._registry is None:
            return
        for relative_path, parked in self._registry.snapshot().items():
            if len(self._pending) >= self._limits.max_pending_files:
                logger.warning(
                    "partial_transfer_restore_refused",
                    relative_path=relative_path,
                    reason="too many files partially received",
                )
                continue
            try:
                resolve_within(self._sync_root, relative_path)
                partial = Path(parked.partial_path)
                resolve_within(self._sync_root, str(partial.relative_to(self._sync_root)))
            except (UnsafePathError, ValueError) as exc:
                logger.warning(
                    "partial_transfer_restore_refused",
                    relative_path=relative_path,
                    reason=f"path no longer valid: {exc}",
                )
                self._registry.clear(relative_path)
                continue
            try:
                actual_size = partial.stat().st_size
            except OSError:
                actual_size = -1
            if actual_size != parked.partial_size:
                logger.warning(
                    "partial_transfer_restore_discarded",
                    relative_path=relative_path,
                    reason=f"partial file size {actual_size} != recorded {parked.partial_size}",
                )
                with contextlib.suppress(OSError):
                    partial.unlink(missing_ok=True)
                self._registry.clear(relative_path)
                continue
            # ADR-0034: a layout-mode partial is only meaningful with
            # the layout it was announced under. If the announcement is
            # still here, resume against it; if it expired (the daemon
            # was down longer than the store's retention window), the
            # partial's bytes sit at sender offsets nobody remembers —
            # committing it legacy-style would place held content at
            # stale offsets, so the record is discarded and the
            # sender's next attempt starts fresh.
            layout: AnnouncedLayout | None = None
            if parked.layout_assembled:
                if self._announced_layouts is None:
                    logger.warning(
                        "partial_transfer_restore_discarded",
                        relative_path=relative_path,
                        reason="layout-mode partial but no announcement store",
                    )
                    with contextlib.suppress(OSError):
                        partial.unlink(missing_ok=True)
                    self._registry.clear(relative_path)
                    continue
                layout = self._announced_layouts.lookup(relative_path, parked.fingerprint)
                if layout is None:
                    logger.warning(
                        "partial_transfer_restore_discarded",
                        relative_path=relative_path,
                        reason="layout announcement expired",
                    )
                    with contextlib.suppress(OSError):
                        partial.unlink(missing_ok=True)
                    self._registry.clear(relative_path)
                    continue
            self._pending[relative_path] = _PendingFile(
                partial=partial,
                received_indices=set(parked.indices),
                version_vector=(
                    VersionVector(dict(parked.version_counters))
                    if parked.version_counters is not None
                    else None
                ),
                # No attempt is in progress after a restart: the next
                # arriving push starts a fresh one, counted from zero.
                fingerprint=parked.fingerprint,
                dest_mtime_ns=parked.dest_mtime_ns,
                dest_size=parked.dest_size,
                layout=layout,
            )
            logger.info(
                "partial_transfer_restored",
                relative_path=relative_path,
                chunks_received=len(parked.indices),
            )

    def _destination_unchanged(self, pending: _PendingFile, destination: Path) -> bool:
        """Whether the destination is the file this partial was seeded from."""
        current = _stat_fingerprint(destination)
        if pending.dest_mtime_ns is None:
            return current is None  # absent then, absent now
        if current is None:
            return False  # present then, gone now
        return current == (pending.dest_mtime_ns, pending.dest_size)


def _stat_fingerprint(destination: Path) -> tuple[int, int] | None:
    """The destination's (mtime ns, size), or ``None`` if it doesn't exist.

    The cheap identity a finalize-time guard can compare: a pull or a
    local edit that lands on the destination mid-transfer changes at
    least one of the two.
    """
    try:
        stat = destination.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)
