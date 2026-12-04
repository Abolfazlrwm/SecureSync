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
    """

    collection: ChunkCollection
    version: VersionVector | None
    partial: PartialInventory | None = None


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


class ManifestExchangeTransport(ABC):
    """Requests a peer's chunk manifest, and specific chunks' bytes, for a file."""

    @abstractmethod
    async def request_manifest(self, peer: Peer, relative_path: str) -> ManifestWithVersion | None:
        """Request `peer`'s manifest for `relative_path`.

        Args:
            peer: The peer to request the manifest from.
            relative_path: The file to request a manifest for, as a
                path relative to each side's own sync root. Never an
                absolute path — the two peers' sync directories
                generally live at different absolute locations, so an
                absolute path can't be a shared identifier between them.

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
