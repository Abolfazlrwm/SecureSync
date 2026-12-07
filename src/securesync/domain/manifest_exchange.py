"""Domain port for exchanging chunk manifests with a peer over the network.

Sits alongside :class:`~securesync.domain.transfer.TransferTransport`:
that port only *pushes* chunk bytes (`send_chunk`) — its
`request_chunks` never actually asks the peer for anything, it just
waits for whatever the peer already decided to push (see
``docs/adr/0017-tcp-transfer-transport.md``'s and
``0018-key-exchange-handshake.md``'s disclosed "no real
request/response round trip" limitation). `ManifestExchangeTransport`
is where a real pull lives: `request_manifest` asks what a peer has
for a file; `request_chunks` asks for specific chunks' actual bytes.
See ``docs/adr/0022-file-synchronization-use-case.md``.

`request_manifest` returns a `ManifestWithVersion` — the chunk
collection paired with the `VersionVector` the peer
recorded for that file's causal history — so callers can decide
which direction to sync (push, pull, conflict, noop) without
re-fetching metadata from a second port. See
``docs/adr/0024-version-aware-sync-direction.md``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass

from securesync.domain.chunk import Chunk, ChunkCollection
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import Peer


@dataclass(frozen=True, slots=True)
class PartialInventory:
    """A peer's report of the partial transfer it currently holds for a file.

    Served alongside a manifest response (ADR-0032): when the peer is
    mid-way through assembling this file from an interrupted push, the
    response describes what it already holds, so the sender can
    re-transmit only the chunks that are actually missing instead of
    the whole file. ``fingerprint`` is the manifest fingerprint the
    interrupted push declared — a sender whose own fingerprint differs
    must ignore the inventory entirely, because the parked bytes
    belong to a different layout of the file.

    Attributes:
        fingerprint: The manifest fingerprint of the parked partial's
            layout.
        indices: The chunk indices the peer has already received and
            verified for that layout.
    """

    fingerprint: str
    indices: frozenset[int]


@dataclass(frozen=True, slots=True)
class AnnouncedLayout:
    """A sender's declaration of the chunk layout it is about to push (ADR-0034).

    A delta push omits the chunks whose content digests the receiver
    already reported holding. For fixed-size chunking that omission is
    position-stable, but content-defined boundaries follow the bytes:
    one edit shifts every chunk behind it to a new offset while its
    content — and therefore its digest — stays the same. A receiver
    that fills unsent regions by seeding its existing file then
    assembles stale bytes at the new offsets and commits a silently
    corrupted file.

    The layout is the missing information: per chunk of the pushed
    file, its index, offset, size and content digest. A receiver that
    stores it can rebuild the file exactly — arriving chunks are
    written at their declared offsets, and every omitted chunk's bytes
    are copied from the receiver's own seeded copy at the offset the
    receiver's baseline assigned that digest. ``fingerprint`` binds
    the layout to the push attempts that may use it (the same value
    the push's ``manifest_fingerprint`` carries).

    Attributes:
        fingerprint: The manifest fingerprint of the announced layout.
        collection: The sender's complete manifest for the file. Its
            ``source_path`` is the sender's local path — meaningless
            to the receiver, which must never resolve or store it.
    """

    fingerprint: str
    collection: ChunkCollection


@dataclass(frozen=True, slots=True)
class ManifestWithVersion:
    """A peer's manifest paired with the VersionVector that describes its lineage.

    Attributes:
        collection: The ChunkCollection the peer holds for this file.
        version: The VersionVector the peer recorded for this file's
            causal history. ``None`` means the peer has the file but
            no recorded version (e.g. a peer that doesn't track
            version vectors).
        partial: The peer's partial-transfer inventory for this file
            (ADR-0032), or ``None`` when the peer holds no partial
            for it — the answer of peers without resumable-transfer
            support, and of any request for a file that is not
            mid-assembly.
        layout_acknowledged: Whether the peer accepted and stored this
            request's layout announcement (ADR-0034). ``False`` for
            peers that predate the announcement — a sender must then
            filter its push conservatively (same digest *and* same
            offset) because an unacknowledged receiver cannot
            reposition held content.
    """

    collection: ChunkCollection
    version: VersionVector | None
    partial: PartialInventory | None = None
    layout_acknowledged: bool = False
    # False for the synthetic baseline used to report parked push progress.
    # A pull must never install that inventory as a real zero-byte file.
    committed: bool = True
    # Negotiated only for an accepted zero-byte layout; old receivers may
    # seed their partial and would not safely truncate a non-empty file.
    empty_push_accepted: bool = False


@dataclass(frozen=True, slots=True)
class DeleteAcknowledgement:
    """A peer's answer to a delete notification (see ADR-0028).

    Attributes:
        deleted: Whether the peer applied the deletion (removing its
            local copy and recording the tombstone). ``False`` means
            the peer kept its copy; `reason` says why.
        reason: A short, machine-comparable token for why the deletion
            was applied or refused — ``"applied"``,
            ``"already_deleted"``, ``"local_newer"``,
            ``"concurrent_edit_kept"``, ``"unversioned_delete_refused"``,
            ``"path_is_directory"``, ``"unsafe_path"``, or
            ``"no_delete_handler"``.
    """

    deleted: bool
    reason: str


class AnnouncedLayoutStore(ABC):
    """Holds the layouts peers have announced they are about to push (ADR-0034).

    The manifest exchange writes an announcement when a request
    carries one and it validates; the push receiver reads it back when
    a fingerprinted push arrives, so it can assemble the file from the
    declared positions instead of assuming the receiver's baseline
    layout still holds. Entries are transient state — the receiver
    needs a layout only for the duration of the push that references
    it — so the store bounds its own size and expires stale entries;
    a lookup that misses is a legacy push, which the receiver handles
    the pre-0034 way.
    """

    @abstractmethod
    def record(self, relative_path: str, layout: AnnouncedLayout) -> bool:
        """Store an announced layout for ``relative_path``.

        Args:
            relative_path: The sync-relative path the layout describes
                (already validated by the transport's path guard).
            layout: The announced layout to store.

        Returns:
            ``True`` if stored — the transport may acknowledge the
            announcement. ``False`` if refused (invalid, oversized,
            or the store is at capacity); the requester then falls
            back to conservative filtering.
        """
        raise NotImplementedError

    @abstractmethod
    def lookup(self, relative_path: str, fingerprint: str) -> AnnouncedLayout | None:
        """Return the announced layout matching path and fingerprint, if any.

        A missing entry is not an error: it means the announcement
        expired or was never made, and the push must be handled the
        legacy way (or refused — never committed on a guessed
        layout).
        """
        raise NotImplementedError

    @abstractmethod
    def clear(self, relative_path: str, fingerprint: str) -> None:
        """Drop the announcement for ``relative_path`` with ``fingerprint``.

        Called when the assembly that used it finalizes or is
        discarded. Must be safe to call when nothing matches.
        """
        raise NotImplementedError

    @abstractmethod
    def expire(self) -> None:
        """Drop every announcement past its retention window.

        Called periodically by the same housekeeping pass that sweeps
        expired partial transfers, so an abandoned announcement cannot
        accumulate.
        """
        raise NotImplementedError


class ManifestExchangeTransport(ABC):
    """Requests a peer's chunk manifest, and specific chunks' bytes, for a file."""

    @abstractmethod
    async def request_manifest(
        self,
        peer: Peer,
        relative_path: str,
        *,
        announced_layout: AnnouncedLayout | None = None,
    ) -> ManifestWithVersion | None:
        """Request `peer`'s manifest for `relative_path`.

        Args:
            peer: The peer to request the manifest from.
            relative_path: The file to request a manifest for, as a
                path relative to each side's own sync root. Never an
                absolute path — the two peers' sync directories
                generally live at different absolute locations, so an
                absolute path can't be a shared identifier between them.
            announced_layout: This device's own layout for the file,
                when the caller is about to push it (ADR-0034).
                ``None`` for callers that only intend to read the
                peer's state (pull, direction resolution, delete
                negotiation). The peer stores the layout and
                acknowledges it in the response if it understands the
                announcement; a sender that pushes filtered chunks may
                only rely on hash-only omission when the response
                carries that acknowledgement.

        Returns:
            The peer's manifest + version vector for that file, or
            `None` if the peer doesn't have (or doesn't recognize) that file.

        Raises:
            OSError: If the peer can't be reached.
        """
        raise NotImplementedError

    @abstractmethod
    async def notify_delete(
        self, peer: Peer, relative_path: str, tombstone_vector: VersionVector
    ) -> DeleteAcknowledgement:
        """Notify `peer` that `relative_path` was deleted here (ADR-0028).

        The receiver decides — not the sender. It is the side that
        holds its own lineage for the file, so it can tell "my copy is
        older than your delete" (apply) from "I edited the file after
        you deleted it" (keep). The sender only knows its own tombstone
        vector; comparing on the sender's side would need a second
        round trip and would still reason from incomplete information.

        Args:
            peer: The peer to notify.
            relative_path: The deleted file, as a path relative to
                each side's own sync root — never an absolute path.
            tombstone_vector: The sender's tombstone `VersionVector`
                for the file. An empty vector carries no causal
                information and is refused by receivers.

        Returns:
            The peer's :class:`DeleteAcknowledgement`.

        Raises:
            OSError: If the peer can't be reached.
        """
        raise NotImplementedError

    @abstractmethod
    def request_chunks(
        self, peer: Peer, relative_path: str, chunk_hashes: list[str]
    ) -> AsyncIterator[Chunk]:
        """Request specific chunks' bytes for `relative_path` from `peer`, by hash.

        Unlike :meth:`~securesync.domain.transfer.TransferTransport.request_chunks`,
        this is a real pull: the peer is actively asked for exactly
        these chunks and reads them from its own copy of the file to
        answer, rather than the caller waiting for whatever the peer
        happens to have already pushed.

        Args:
            peer: The peer to request chunks from.
            relative_path: The file the requested chunks belong to,
                as a path relative to each side's own sync root.
            chunk_hashes: The hex digests of the chunks to request.

        Yields:
            Each requested chunk that the peer actually has, with its
            real data. A hash the peer doesn't have is silently
            omitted rather than erroring the whole request.

        Raises:
            OSError: If the peer can't be reached.
        """
        raise NotImplementedError
