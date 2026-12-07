"""Use case: synchronize one file with a peer, in an explicit direction.

Composes manifest exchange, delta computation and chunk transfer
into one end-to-end file sync: request the peer's manifest, diff it
against the local one, and transfer whichever chunks are missing.

`push` and `pull` are deliberately separate, explicit-direction
methods rather than one method that tries to reconcile both
directions automatically. A pure hash-set diff cannot tell "I have
new content the peer needs" apart from "I have stale content the peer
has already moved past" — both look identical to
:class:`~securesync.domain.delta.DeltaCalculator`, which has no
timestamp or version information to break the tie. The first
bidirectional version of this use case produced exactly that
corruption (a device's fresh local edit overwritten by a peer's
stale copy of the same chunk). Requiring the caller to say which
direction it means removes the ambiguity entirely.

`sync` is the higher-level entry point: it consults
:class:`~securesync.domain.sync_direction.SyncDirectionResolver` and
then dispatches to `push` / `pull` / `noop` / `conflict` handling
automatically using version vectors. An unresolved conflict preserves both copies
unless the caller provides an explicit merge policy. See
``docs/adr/0024-version-aware-sync-direction.md``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

import structlog

from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.transfer_chunks import UploadChunksUseCase
from securesync.domain.chunk import Chunk, ChunkCollection, ChunkMetadata, collection_fingerprint
from securesync.domain.chunk_exceptions import ChunkSourceAccessError, ChunkSourceNotFoundError
from securesync.domain.chunking import ChunkHasher, ChunkingStrategy, ChunkRepository
from securesync.domain.conflict import MergeStrategy, VersionVector
from securesync.domain.delta import DeltaCalculator
from securesync.domain.manifest_exchange import (
    AnnouncedLayout,
    ManifestExchangeTransport,
    ManifestWithVersion,
)
from securesync.domain.networking import Peer
from securesync.domain.reconstruction import ByteMove, FileReconstructor
from securesync.domain.sync_direction import (
    SyncDirection,
    SyncDirectionDecision,
    SyncDirectionResolver,
)
from securesync.shared.exceptions import ChunkEngineError
from securesync.shared.rate_limit import TokenBucketRateLimiter

logger = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class SyncFileResult:
    """The outcome of a `push`, `pull`, or `sync` with a peer.

    Attributes:
        transferred_count: How many chunks were sent or received.
        direction: The direction actually taken (push/pull/noop).
            ``None`` for the explicit `push`/`pull` methods, which
            don't make a direction decision.
    """

    transferred_count: int
    direction: str | None = None
    remote_found: bool = True
    source_version: VersionVector | None = None


def _file_stamp(path: Path) -> tuple[int, int, int, int, int] | None:
    """Snapshot identity and change markers; absence is distinct from an empty file."""
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


async def _disk_step[T, **P](operation: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Do not unlink a staged file while a cancelled task's worker is still using it."""
    worker = asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        with suppress(Exception):
            await worker
        raise


class SyncFileUseCase:
    """Synchronizes one file's content with a peer, in one explicit direction at a time."""

    def __init__(
        self,
        manifest_exchange: ManifestExchangeTransport,
        chunk_file_use_case: ChunkFileUseCase,
        calculate_hashes_use_case: CalculateChunkHashesUseCase,
        upload_use_case: UploadChunksUseCase,
        chunk_repository: ChunkRepository,
        file_reconstructor: FileReconstructor,
        hasher: ChunkHasher,
        local_version_provider: LocalVersionProvider | None = None,
        direction_resolver: SyncDirectionResolver | None = None,
        received_files: RecentlyReceivedFiles | None = None,
        download_limiter: TokenBucketRateLimiter | None = None,
    ) -> None:
        """Initialize the use case.

        Args:
            manifest_exchange: Requests the peer's manifest (and
                `VersionVector`) for the file, and pulls specific
                missing chunks' real bytes (a genuine request/response
                — see ``docs/adr/0022-file-synchronization-use-case.md``
                for why this doesn't use
                :class:`~securesync.domain.transfer.TransferTransport`'s
                `request_chunks`, which only waits passively for
                whatever a peer already chose to push).
            chunk_file_use_case: Reads and hashes the local file's
                chunks with their bytes, for whichever ones need uploading.
            calculate_hashes_use_case: Builds the local manifest
                (metadata only) to diff against the peer's.
            upload_use_case: Sends chunks the peer is missing.
            chunk_repository: Where the resulting local manifest is
                saved as the new baseline once sync completes.
            file_reconstructor: Writes downloaded chunks into the
                local file at their correct offset.
            hasher: Computes content digests for the pull-side
                verification pass — an assembled image commits only
                after every range provably matches the digests the
                peer's manifest declared (ADR-0034).
            local_version_provider: Optional callable returning the
                local `VersionVector` for a given relative path. When
                provided, `sync` uses it together with the peer's
                reported version to decide push/pull/conflict.
            direction_resolver: Optional `SyncDirectionResolver`. When
                omitted, a default stateless instance is used (the
                service is pure, so sharing the default is safe).
            received_files: Registry marking paths written by the pull
                direction, so a local filesystem watcher can tell its
                own echo apart from a user's edit (see
                ``application/received_file_registry``). Optional; the
                one-shot CLI runs no watcher.
        """
        self._manifest_exchange = manifest_exchange
        self._chunk_file_use_case = chunk_file_use_case
        self._calculate_hashes_use_case = calculate_hashes_use_case
        self._upload_use_case = upload_use_case
        self._chunk_repository = chunk_repository
        self._file_reconstructor = file_reconstructor
        self._hasher = hasher
        self._local_version_provider = local_version_provider
        self._direction_resolver = direction_resolver or SyncDirectionResolver()
        self._received_files = received_files
        self._download_limiter = download_limiter
        self._calculator = DeltaCalculator()

    async def push(
        self,
        peer: Peer,
        sync_root: Path,
        relative_path: str,
        strategy: ChunkingStrategy,
        *,
        chunk_size: int,
    ) -> SyncFileResult:
        """Send `peer` every chunk of `relative_path` it doesn't already have.

        Never modifies the local file — this direction only sends,
        never receives.

        Args:
            peer: The peer to push to.
            sync_root: This device's local sync directory —
                `sync_root / relative_path` is the file read from.
            relative_path: The file to push, as a path relative to
                each side's own sync root (see the module docstring
                and ``docs/adr/0022-file-synchronization-use-case.md``
                for why never an absolute path).
            strategy: Decides where each chunk boundary falls.
            chunk_size: Recorded on the manifest built for this push.

        Returns:
            A `SyncFileResult` with how many chunks were sent.

        Raises:
            ChunkSourceNotFoundError: If the local file doesn't exist.
            ChunkSourceAccessError: If the local file can't be read.
        """
        source_path = sync_root / relative_path
        current = await self._calculate_hashes_use_case.build_manifest(
            source_path, strategy, chunk_size=chunk_size
        )
        # ADR-0032: fingerprint the complete layout being pushed, and
        # ADR-0034: announce that layout to the peer alongside the
        # manifest request. A peer that stores and acknowledges the
        # layout can re-position content it already holds, which is
        # what makes hash-only delta filtering safe when the pushed
        # layout has moved chunks to new offsets; a peer that doesn't
        # acknowledge (older release, refused announcement) gets the
        # conservative same-offset filtering instead.
        fingerprint = collection_fingerprint(current)
        peer_mv = await self._manifest_exchange.request_manifest(
            peer,
            relative_path,
            announced_layout=AnnouncedLayout(fingerprint=fingerprint, collection=current),
        )
        # Find out what the peer already holds of exactly this layout —
        # a parked partial from an interrupted earlier attempt. Chunks
        # whose indices are parked are not re-sent; the wire carries
        # only what is actually missing.
        resume_indices = self._resume_indices(peer_mv, fingerprint)
        if resume_indices:
            logger.info(
                "push_resuming_partial",
                peer_id=peer.device_id,
                relative_path=relative_path,
                chunks_already_held=len(resume_indices),
            )
        peer_collection = (
            replace(peer_mv.collection, source_path=source_path) if peer_mv is not None else None
        )
        local_version = (
            await self._local_version_provider(relative_path)
            if self._local_version_provider is not None
            else None
        )

        # ADR-0034: hash-only matching omits chunks whose digest the
        # peer holds anywhere; that omission is only safe when the peer
        # acknowledged the layout announcement, because only then can
        # it place held content at the new offsets. Without the
        # acknowledgement, a chunk must also sit at the same offset —
        # "bytes already present" and "bytes in the right place" are
        # then the same statement, which is what a seeding receiver
        # actually relies on.
        layout_acknowledged = peer_mv.layout_acknowledged if peer_mv is not None else False
        upload_plan = self._calculator.compute(
            baseline=peer_collection,
            current=current,
            require_same_offset=not layout_acknowledged,
        )
        if layout_acknowledged:
            logger.debug(
                "push_layout_acknowledged",
                peer_id=peer.device_id,
                relative_path=relative_path,
            )
        if (
            peer_collection is not None
            and peer_collection.total_size > current.total_size
            and not layout_acknowledged
        ):
            raise ChunkEngineError("Peer cannot safely truncate this file without layout support")
        planned = upload_plan.chunks_to_transfer
        if (
            not planned
            and current.chunks
            and peer_collection is not None
            and layout_acknowledged
            and collection_fingerprint(peer_collection) != fingerprint
        ):
            # All bytes are held, but the layout changed. One real frame wakes
            # the receiver so it can assemble, verify and commit the new image.
            planned = (min(current.chunks, key=lambda chunk: chunk.size),)
        transferable = [m for m in planned if m.index not in resume_indices]
        if resume_indices and not transferable and planned:
            # The inventory claims to cover everything the plan needs.
            # With consistent state this cannot happen (an assembly
            # that received its last chunk finalizes and parks
            # nothing), so treat it as stale or hostile and fall back
            # to the unfiltered plan rather than sending nothing — a
            # parked assembly that never receives another chunk would
            # otherwise sit forever.
            logger.warning(
                "push_resume_inventory_covers_all",
                peer_id=peer.device_id,
                relative_path=relative_path,
                action="sending_unfiltered",
            )
            transferable = list(planned)
        needs_empty_commit = not current.chunks and (
            peer_mv is None or not peer_mv.committed or peer_mv.collection.total_size != 0
        )
        if needs_empty_commit:
            if peer_mv is None or not peer_mv.empty_push_accepted:
                raise ChunkEngineError(
                    "Peer does not support pushing an empty file; upgrade the peer"
                )

            # A zero-byte file has no content chunks. One authenticated, hashed
            # empty frame initiates the usual receiver commit/tombstone checks.
            async def empty_frame() -> AsyncIterator[Chunk]:
                metadata = ChunkMetadata("empty-file", 0, 0, 0, self._hasher.hash(b""))
                yield Chunk(metadata, b"")

            await self._upload_use_case.execute(
                peer,
                empty_frame(),
                relative_path=relative_path,
                total_chunks=1,
                version_vector=local_version,
                manifest_fingerprint=fingerprint,
                push_id=uuid.uuid4().hex,
            )
        elif transferable:
            positions = {metadata.index: metadata for metadata in transferable}
            await self._upload_use_case.execute(
                peer,
                self._filter_chunks_to_upload(source_path, strategy, positions),
                relative_path=relative_path,
                # The count of chunks actually being sent *in this
                # attempt* — the plan minus what the peer's parked
                # partial already covers. An incremental update or a
                # resumed transfer only retransmits what is missing;
                # the receiving side finalizes on this declared count
                # (see ReceivePushedFilesUseCase / ADR-0026/0032).
                total_chunks=len(positions),
                version_vector=local_version,
                manifest_fingerprint=fingerprint,
                push_id=uuid.uuid4().hex,
            )
        await asyncio.to_thread(self._chunk_repository.save, current)

        logger.info(
            "file_pushed",
            peer_id=peer.device_id,
            relative_path=relative_path,
            transferred_count=len(transferable),
        )
        return SyncFileResult(transferred_count=len(transferable))

    async def pull(
        self,
        peer: Peer,
        sync_root: Path,
        relative_path: str,
        strategy: ChunkingStrategy,
        *,
        chunk_size: int,
    ) -> SyncFileResult:
        """Fetch from `peer` every chunk of `relative_path` missing locally.

        Never sends anything to the peer — this direction only
        receives, never pushes.

        Args:
            peer: The peer to pull from.
            sync_root: This device's local sync directory —
                `sync_root / relative_path` is the file written to.
            relative_path: The file to pull, as a path relative to
                each side's own sync root.
            strategy: Decides where each chunk boundary falls.
            chunk_size: Recorded on manifests built during this pull.

        Returns:
            A `SyncFileResult` with how many chunks were received. Zero
            if the peer doesn't have this file at all.
        """
        source_path = sync_root / relative_path
        original = _file_stamp(source_path)
        current = await self._local_manifest_or_empty(source_path, strategy, chunk_size)
        peer_mv = await self._manifest_exchange.request_manifest(peer, relative_path)
        if peer_mv is None or not peer_mv.committed:
            return SyncFileResult(transferred_count=0, remote_found=False)
        peer_manifest = replace(peer_mv.collection, source_path=source_path)

        # ADR-0034: hash-only matching, plus placement. This device
        # holds the peer's complete manifest, so every chunk the plan
        # reuses can be placed at the peer's declared offset even when
        # that offset differs from where the local baseline has the
        # same digest — the repositioning a push receiver needs an
        # announcement for, a pull gets for free. Reused chunks'
        # bytes are copied from the seeded local copy; only chunks the
        # peer serves cross the wire.
        download_plan = self._calculator.compute(baseline=current, current=peer_manifest)
        # Same digests at the same offsets, but a different overall
        # layout (collection fingerprint covers offsets and sizes, the
        # per-chunk plan does not) means the file must be re-laid-out
        # even though nothing crosses the wire.
        needs_relayout = (
            collection_fingerprint(current) != collection_fingerprint(peer_manifest)
            or original is None
        )
        if _file_stamp(source_path) != original:
            raise ChunkSourceAccessError(f"Local file changed during pull: {relative_path!r}")
        if download_plan.transfer_count == 0 and not needs_relayout:
            await asyncio.to_thread(self._chunk_repository.save, current)
            logger.info(
                "file_pulled",
                peer_id=peer.device_id,
                relative_path=relative_path,
                transferred_count=0,
            )
            return SyncFileResult(transferred_count=0, source_version=peer_mv.version)

        local_offsets: dict[str, int] = {}
        for held in current.chunks:
            if held.chunk_hash is not None:
                local_offsets.setdefault(held.chunk_hash.digest, held.offset)
        received: set[int] = set()
        with ExitStack() as cleanup:
            scratch = self._file_reconstructor.begin_partial(source_path, seed=False)
            cleanup.callback(self._file_reconstructor.abort_partial, scratch)
            try:
                if download_plan.transfer_count > 0:
                    async for chunk in self._request_download(
                        peer, relative_path, download_plan.chunks_to_transfer
                    ):
                        await _disk_step(
                            self._file_reconstructor.write_chunk_at_offset, scratch, chunk
                        )
                        received.add(chunk.metadata.index)

                # Place every chunk the plan reused: same digest, position
                # the peer's layout assigns it, bytes from the local copy.
                # A reused chunk whose bytes this device cannot produce
                # means the local baseline didn't actually hold it — a
                # plan/manifest mismatch — so the pull fails closed rather
                # than committing a hole.
                moves: list[ByteMove] = []
                for entry in peer_manifest.chunks:
                    if entry.index in received:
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
                    source_offset = local_offsets.get(digest) if digest is not None else None
                    if source_offset is None:
                        raise ChunkEngineError(
                            f"pull plan reuses chunk {entry.index} of {relative_path!r} "
                            "whose bytes are not held locally; refusing to assemble a hole"
                        )
                    moves.append(
                        ByteMove(
                            source_index=1,
                            source_offset=source_offset,
                            destination_offset=entry.offset,
                            size=entry.size,
                        )
                    )

                def prepare_image() -> Path:
                    image = self._file_reconstructor.assemble_image(
                        [scratch, source_path], moves, total_size=peer_manifest.total_size
                    )
                    cleanup.callback(self._file_reconstructor.abort_partial, image)
                    return image

                image = await _disk_step(prepare_image)
            except (ChunkEngineError, OSError) as exc:
                raise ChunkSourceAccessError(
                    f"failed to pull {relative_path!r} from {peer.device_id}: {exc}"
                ) from exc
            if not await _disk_step(self._verify_pulled_image, image, peer_manifest):
                raise ChunkEngineError(
                    f"pulled image for {relative_path!r} does not match the peer's "
                    "declared digests; refusing to commit"
                )
            if _file_stamp(source_path) != original:
                raise ChunkSourceAccessError(f"Local file changed during pull: {relative_path!r}")
            # Suppress the event for our atomic rename, not unrelated user edits
            # made while the download is in progress.
            if self._received_files is not None:
                self._received_files.record(relative_path)
            self._file_reconstructor.commit_partial(source_path, image)
        transferred_count = len(received)

        final_manifest = await self._calculate_hashes_use_case.build_manifest(
            source_path, strategy, chunk_size=chunk_size
        )
        await asyncio.to_thread(self._chunk_repository.save, final_manifest)
        if self._received_files is not None:
            # The bytes just written came from the peer, not a local
            # edit. Mark it so the watcher (if one runs) doesn't treat
            # its own echo as a user edit and bump this device's
            # counter — that bump would make the peer's next version
            # look concurrent instead of newer (see the registry).
            self._received_files.record(relative_path)

        logger.info(
            "file_pulled",
            peer_id=peer.device_id,
            relative_path=relative_path,
            transferred_count=transferred_count,
        )
        return SyncFileResult(transferred_count=transferred_count, source_version=peer_mv.version)

    async def sync(
        self,
        peer: Peer,
        sync_root: Path,
        relative_path: str,
        strategy: ChunkingStrategy,
        *,
        chunk_size: int,
        merge_strategy: MergeStrategy | None = None,
    ) -> SyncFileResult:
        """Decide direction, then push / pull / noop / conflict-handle accordingly.

        Compare causal versions before transferring content. A conflict preserves
        both copies unless the caller supplies an explicit merge strategy;
        detection timestamps are not a reliable clock for edits on other devices.
        """
        source_path = sync_root / relative_path
        local_collection = await self._local_manifest_or_empty(source_path, strategy, chunk_size)
        local_version = (
            await self._local_version_provider(relative_path)
            if self._local_version_provider is not None
            else None
        )

        peer_mv = await self._request_peer_manifest_with_version(peer, relative_path)
        if peer_mv is None or not peer_mv.committed:
            # Peer doesn't have it at all — only meaningful if we do.
            if source_path.is_file():
                logger.info(
                    "file_pushed_no_peer_manifest",
                    peer_id=peer.device_id,
                    relative_path=relative_path,
                )
                return await self.push(
                    peer, sync_root, relative_path, strategy, chunk_size=chunk_size
                )
            return SyncFileResult(transferred_count=0, direction=SyncDirection.NOOP.value)

        if (
            local_version is None
            and not source_path.exists()
            and peer_mv.collection.total_size == 0
        ):
            return await self.pull(peer, sync_root, relative_path, strategy, chunk_size=chunk_size)

        decision: SyncDirectionDecision = self._direction_resolver.resolve(
            local_collection=local_collection,
            local_version=local_version,
            remote_collection=peer_mv.collection,
            remote_version=peer_mv.version,
        )
        logger.info(
            "sync_direction_resolved",
            peer_id=peer.device_id,
            relative_path=relative_path,
            direction=decision.direction.value,
            reason=decision.reason,
        )

        if decision.direction is SyncDirection.PUSH:
            return await self.push(peer, sync_root, relative_path, strategy, chunk_size=chunk_size)
        if decision.direction is SyncDirection.PULL:
            return await self.pull(peer, sync_root, relative_path, strategy, chunk_size=chunk_size)
        if decision.direction is SyncDirection.NOOP:
            return SyncFileResult(transferred_count=0, direction=SyncDirection.NOOP.value)

        if merge_strategy is None:
            logger.warning(
                "file_conflict_preserved",
                peer_id=peer.device_id,
                relative_path=relative_path,
                reason=decision.reason,
            )
            return SyncFileResult(transferred_count=0, direction=SyncDirection.CONFLICT.value)

        # Only an explicit policy may choose a winner.
        from securesync.domain.conflict import ConflictMetadata, ConflictType

        local_conflict = ConflictMetadata(
            conflict_id=f"sync-{relative_path}-{peer.device_id}",
            file_path=relative_path,
            conflict_type=ConflictType.CONCURRENT_MODIFICATION,
            local_version=local_version or VersionVector(),
            remote_version=peer_mv.version or VersionVector(),
            remote_device_id=peer.device_id,
        )
        remote_conflict = ConflictMetadata(
            conflict_id=f"sync-{relative_path}-local",
            file_path=relative_path,
            conflict_type=ConflictType.CONCURRENT_MODIFICATION,
            local_version=peer_mv.version or VersionVector(),
            remote_version=local_version or VersionVector(),
            remote_device_id=self._own_device_id(peer),
        )
        remote_wins = merge_strategy.merge(local_conflict, remote_conflict)
        if remote_wins:
            return await self.pull(peer, sync_root, relative_path, strategy, chunk_size=chunk_size)
        return SyncFileResult(transferred_count=0, direction=SyncDirection.NOOP.value)

    @staticmethod
    def _own_device_id(peer: Peer) -> str:
        """Best-effort 'own device id' for the conflict metadata.

        Falls back to a sentinel string when not threaded through
        the use case explicitly (the use case stays peer-agnostic;
        richer wiring can override it from outside). The conflict ID
        is informational only.
        """
        return peer.address.ip_address or "local"

    async def _request_peer_manifest_with_version(
        self, peer: Peer, relative_path: str
    ) -> ManifestWithVersion | None:
        """Fetch the peer's manifest + version, normalizing the source path."""
        peer_mv = await self._manifest_exchange.request_manifest(peer, relative_path)
        if peer_mv is None:
            return None
        return peer_mv

    async def _local_manifest_or_empty(
        self, source_path: Path, strategy: ChunkingStrategy, chunk_size: int
    ) -> ChunkCollection:
        """Build the local manifest, or an empty one if `source_path` doesn't exist yet."""
        try:
            return await self._calculate_hashes_use_case.build_manifest(
                source_path, strategy, chunk_size=chunk_size
            )
        except ChunkSourceNotFoundError:
            return ChunkCollection(
                source_path=source_path, chunk_size=chunk_size, total_size=0, chunks=()
            )

    @staticmethod
    def _resume_indices(
        peer_manifest: ManifestWithVersion | None, fingerprint: str
    ) -> frozenset[int]:
        """Indices of a matching parked partial the peer already holds (ADR-0032).

        The inventory counts only when its fingerprint equals the one
        this push is about to declare — bytes parked under a different
        layout of the file are somebody else's progress, not ours.
        """
        if peer_manifest is None or peer_manifest.partial is None:
            return frozenset()
        if peer_manifest.partial.fingerprint != fingerprint:
            return frozenset()
        return peer_manifest.partial.indices

    def _verify_pulled_image(self, image: Path, peer_manifest: ChunkCollection) -> bool:
        """Hash every declared range of a pulled image against the peer's manifest.

        The pull-side analogue of the push receiver's layout
        verification (ADR-0034): placement and transfer are both
        trusted only after the assembled image provably matches every
        digest the peer declared. A pull that cannot prove itself
        refuses to commit instead of writing a subtly wrong file.
        """
        try:
            with image.open("rb") as stream:
                for entry in peer_manifest.chunks:
                    if entry.chunk_hash is None or stream.tell() != entry.offset:
                        return False
                    data = stream.read(entry.size)
                    if len(data) != entry.size or self._hasher.hash(data) != entry.chunk_hash:
                        return False
                return stream.tell() == peer_manifest.total_size and not stream.read(1)
        except OSError:
            return False

    async def _request_download(
        self, peer: Peer, path: str, entries: tuple[ChunkMetadata, ...]
    ) -> AsyncIterator[Chunk]:
        # A request selects *all* occurrences of a digest. Charge the entire
        # group once; splitting repeated hashes would download those bytes twice.
        groups: dict[str, int] = {}
        for entry in entries:
            if entry.chunk_hash is not None:
                digest = entry.chunk_hash.digest
                groups[digest] = groups.get(digest, 0) + entry.size
        limiter = self._download_limiter
        if limiter is None:
            async for chunk in self._manifest_exchange.request_chunks(peer, path, list(groups)):
                yield chunk
            return
        batch: list[str] = []
        size = 0
        for digest, count in groups.items():
            if batch and size + count > limiter.burst_bytes:
                await limiter.reserve(size)
                async for chunk in self._manifest_exchange.request_chunks(peer, path, batch):
                    yield chunk
                batch = []
                size = 0
            batch.append(digest)
            size += count
        if batch:
            await limiter.reserve(size)
            async for chunk in self._manifest_exchange.request_chunks(peer, path, batch):
                yield chunk

    async def _filter_chunks_to_upload(
        self,
        source_path: Path,
        strategy: ChunkingStrategy,
        positions: dict[int, ChunkMetadata],
    ) -> AsyncIterator[Chunk]:
        """Send planned positions, not all occurrences of a requested digest."""
        remaining = positions.copy()
        async for chunk in self._chunk_file_use_case.execute(source_path, strategy):
            actual = chunk.metadata
            expected = remaining.pop(actual.index, None)
            if expected is None:
                continue
            if (actual.offset, actual.size, actual.chunk_hash) != (
                expected.offset,
                expected.size,
                expected.chunk_hash,
            ):
                raise ChunkSourceAccessError(f"File changed while preparing upload: {source_path}")
            yield chunk
        if remaining:
            raise ChunkSourceAccessError(f"File shortened while preparing upload: {source_path}")


class LocalVersionProvider(Protocol):
    """Callable returning the local VersionVector for a relative path.

    A `Protocol` (structural typing), not a concrete base class to
    subclass — this was previously a plain class, which meant mypy
    rejected any ordinary async function passed for this parameter
    (only an actual `LocalVersionProvider` instance satisfied it) even
    though the runtime behavior — "any async callable with this
    signature" — always worked correctly; `main.py` passing a plain
    local function is what surfaced this.
    """

    async def __call__(self, relative_path: str) -> VersionVector | None: ...
