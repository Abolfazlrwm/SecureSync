"""Use cases: propagate a local deletion to peers, and apply one from a peer.

ADR-0028. Before this module a deletion was local-only: the deleting
device wrote a tombstone (so its own auto-push never resurrected the
file), but every peer kept its copy forever. The two use cases here
close that gap as one protocol exchange:

``PropagateDeletionUseCase`` — the deleting side. After the tombstone
is recorded, every currently-online peer is told about the deletion.
It also runs when a peer *joins later*: a tombstone survives in the
metadata store, so a device that comes online after the deletion
happened is told then (``SyncOrchestrator._auto_push_known_files``
propagates tombstones alongside content).

``RemoteDeleteApplier`` — the receiving side, and the holder of the
actual policy. It is the side that knows its own lineage for the file,
so it — not the sender — decides what the deletion means:

* its copy is older than the tombstone → apply: remove the file,
  drop its chunk baseline, record the tombstone;
* it never knew the file → apply the tombstone alone (cheap
  bookkeeping that keeps a later content push from resurrecting the
  file);
* it already tombstoned the file → idempotent ``already_deleted``;
* it *edited* the file after (or concurrently with) the deletion →
  refuse: an edit is never destroyed by a delete it does not descend
  from. Concurrent edit and concurrent delete both survive; the user
  can reconcile manually. This is deliberately data-loss-averse —
  the alternative (last-writer-wins on delete-vs-edit) deletes work
  someone did.
* the notification carries an empty version vector (no causal
  information at all) → refuse: a deletion without proof of lineage
  could otherwise erase a file this device knows nothing about.

Both sides require a non-empty tombstone vector. On the deleting side
that is produced by ``mark_file_deleted`` bumping the local counter;
the daemon always has a ``device_id``, so an empty vector only arises
from a misconfigured or hostile sender.

The ack round trip started as observability — the receiver has already
committed (or refused) by the time it answers, so the sender's log
line reflects what actually happened on the peer. Since ADR-0030 the
acknowledgements are also *stored* (when an ack store is wired): every
``applied``/``already_deleted`` answer, and this device's own
acknowledgement of a tombstone it applied or created, feeds the
tombstone reconciliation pass that eventually prunes the tombstone.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import structlog

from securesync.application.received_file_registry import RecentlyReceivedFiles
from securesync.domain.chunking import ChunkRepository
from securesync.domain.conflict import VersionVector
from securesync.domain.manifest_exchange import ManifestExchangeTransport
from securesync.domain.metadata import FileMetadata, MetadataRepository, TombstoneAckRepository
from securesync.domain.networking import Peer
from securesync.shared.safe_path import UnsafePathError, resolve_within

logger = structlog.get_logger(__name__)

#: Reason tokens the receiver may put in a :class:`~securesync.domain.
#: manifest_exchange.DeleteAcknowledgement`. Documented here because
#: they are part of the observable behavior of the exchange, not just
#: log text.
APPLIED = "applied"
ALREADY_DELETED = "already_deleted"
LOCAL_NEWER = "local_newer"
CONCURRENT_EDIT_KEPT = "concurrent_edit_kept"
UNVERSIONED_DELETE_REFUSED = "unversioned_delete_refused"
PATH_IS_DIRECTORY = "path_is_directory"


class PropagateDeletionUseCase:
    """Notifies every online peer that a locally deleted file is gone (ADR-0028).

    Best-effort per peer: a peer that is unreachable, has no
    confirmed session, or answers ``deleted=False`` is logged and
    skipped — one failing peer must not stop the others, and a
    refused deletion is the receiver's policy decision to make, not
    an error to retry blindly.

    Args:
        manifest_exchange: The port the FILE_DELETE notifications go
            out on (encrypted, session-authenticated like every other
            manifest exchange message).
        device_id: This device's identity. Present in production; the
            tombstone vector is what actually carries the causal
            claim, so this is only used to enrich log lines.
        ack_store: Where a peer's ``applied``/``already_deleted``
            acknowledgement is recorded for tombstone reconciliation
            (ADR-0030). Optional: ``None`` keeps 1.8 behaviour (acks
            are logged, never stored) for minimal wiring in tests.
    """

    def __init__(
        self,
        manifest_exchange: ManifestExchangeTransport,
        device_id: str | None,
        ack_store: TombstoneAckRepository | None = None,
    ) -> None:
        """Initialize with the transport to notify on and this device's identity."""
        self._manifest_exchange = manifest_exchange
        self._device_id = device_id
        self._ack_store = ack_store

    async def propagate(
        self,
        relative_path: str,
        tombstone_vector: VersionVector,
        peers: list[Peer],
    ) -> int:
        """Tell every peer in `peers` that `relative_path` was deleted here.

        Args:
            relative_path: The deleted file, relative to the sync root.
            tombstone_vector: The deleting device's tombstone
                `VersionVector`. An empty vector is refused locally —
                nothing is sent at all — because a deletion without
                lineage could erase a file on a peer that has no way
                to check it.
            peers: The peers to notify. Callers pass the currently
                online peers (or the one peer that just came online).

        Returns:
            How many peers applied the deletion. Refusals and
            failures are logged, not raised.
        """
        if not tombstone_vector.counters:
            logger.warning(
                "delete_propagation_skipped_unversioned",
                relative_path=relative_path,
            )
            return 0

        applied_count = 0
        for peer in peers:
            try:
                ack = await self._manifest_exchange.notify_delete(
                    peer, relative_path, tombstone_vector
                )
            except Exception as e:
                logger.warning(
                    "delete_propagation_failed",
                    peer_id=peer.device_id,
                    relative_path=relative_path,
                    error=str(e),
                )
                continue
            if ack.deleted:
                applied_count += 1
                if self._ack_store is not None:
                    try:
                        await self._ack_store.record_ack(relative_path, peer.device_id, ack.reason)
                    except Exception as e:  # noqa: BLE001 — bookkeeping must not break sync
                        logger.warning(
                            "tombstone_ack_record_failed",
                            peer_id=peer.device_id,
                            relative_path=relative_path,
                            error=str(e),
                        )
                logger.info(
                    "delete_propagated",
                    peer_id=peer.device_id,
                    relative_path=relative_path,
                    reason=ack.reason,
                )
            else:
                logger.info(
                    "delete_refused_by_peer",
                    peer_id=peer.device_id,
                    relative_path=relative_path,
                    reason=ack.reason,
                )
        return applied_count


class RemoteDeleteApplier:
    """Applies (or refuses) a peer's delete notification locally (ADR-0028).

    The whole deletion policy lives here: the TCP transport only
    authenticates the frame and path-checks the name before handing
    it over. Callable with the signature the transport's
    ``delete_handler`` protocol expects.

    Args:
        metadata_repo: Where this device's per-file lineage and the
            resulting tombstone are recorded.
        chunk_repository: This device's chunk baselines. A deleted
            file's baseline must be dropped — a tombstoned file that
            still serves a manifest would let a peer re-download
            content the lineage says is gone.
        sync_root: This device's sync directory; the notification's
            relative path is resolved (and confined) against it.
        device_id: This device's identity, used only for log lines —
            the tombstone saved here is the *sender's* vector merged
            with any local lineage, with no bump of the local counter:
            this device did not change the file, it acknowledged a
            deletion. (A bump would make a later re-creation of the
            file by the original author look concurrent with its own
            delete.)
        received_files: Echo registry shared with the filesystem
            watcher. Recording the path *before* the unlink keeps the
            watcher from treating the removal as a user edit and
            re-propagating this device's own tombstone in a loop.
        ack_store: Where this device's own "I hold no copy"
            acknowledgement is recorded for tombstone reconciliation
            (ADR-0030) — recorded for both ``applied`` and the
            idempotent ``already_deleted``. Optional: ``None`` keeps
            1.8 behaviour (no ack bookkeeping) for minimal test
            wiring.
    """

    def __init__(
        self,
        metadata_repo: MetadataRepository,
        chunk_repository: ChunkRepository,
        sync_root: Path,
        device_id: str | None,
        received_files: RecentlyReceivedFiles | None = None,
        ack_store: TombstoneAckRepository | None = None,
    ) -> None:
        """Initialize with the stores and guards the policy needs."""
        self._metadata_repo = metadata_repo
        self._chunk_repository = chunk_repository
        self._sync_root = sync_root
        self._device_id = device_id
        self._received_files = received_files
        self._ack_store = ack_store

    async def handle_delete(
        self, relative_path: str, tombstone_vector: VersionVector
    ) -> tuple[bool, str]:
        """Apply or refuse one peer's deletion of `relative_path`.

        Args:
            relative_path: The deleted file, relative to the sync root
                (already path-checked by the transport, re-checked
                here — the guard is cheap and the operation is
                destructive).
            tombstone_vector: The deleting peer's tombstone vector.

        Returns:
            ``(applied, reason)`` — the pair the transport turns into
            a `DeleteAcknowledgement`. Reasons are the module-level
            tokens above.
        """
        if not tombstone_vector.counters:
            return False, UNVERSIONED_DELETE_REFUSED

        try:
            resolved = resolve_within(self._sync_root, relative_path)
        except UnsafePathError:
            return False, "unsafe_path"

        existing = await self._metadata_repo.get_file_metadata(relative_path)
        local_vector = existing.version_vector if existing is not None else None

        if existing is not None and not existing.is_deleted and local_vector is not None:
            if local_vector.is_concurrent(tombstone_vector):
                # An edit this device made without having seen the
                # deletion. Destroying it on a peer's say-so would be
                # data loss; both versions survive instead.
                logger.info(
                    "remote_delete_refused_concurrent",
                    relative_path=relative_path,
                    device_id=self._device_id,
                )
                return False, CONCURRENT_EDIT_KEPT
            if tombstone_vector <= local_vector and local_vector != tombstone_vector:
                # This device's copy is a causal descendant of the
                # file state the deletion removes: the edit is newer
                # than the delete. Keep it.
                logger.info(
                    "remote_delete_refused_local_newer",
                    relative_path=relative_path,
                    device_id=self._device_id,
                )
                return False, LOCAL_NEWER

        if resolved.is_dir():
            # Never recursive: a peer cannot delete a directory's
            # contents by notifying about the directory.
            return False, PATH_IS_DIRECTORY

        already_deleted = existing is not None and existing.is_deleted
        if not already_deleted and resolved.exists():
            # Suppress the watcher's echo BEFORE the unlink: the
            # DELETED event fires the moment the file is gone, and the
            # observer may outrun the metadata save below.
            if self._received_files is not None:
                self._received_files.record(relative_path)
            # missing_ok closes the race between the exists() check
            # above and the unlink itself (the user may delete the file
            # in between); FileNotFoundError must not escape into the
            # transport's connection handler.
            await asyncio.to_thread(resolved.unlink, missing_ok=True)

        # A tombstoned file must not keep advertising its old manifest,
        # and a stale baseline must not survive its content.
        await asyncio.to_thread(self._chunk_repository.discard, resolved)

        merged = (
            local_vector.merge(tombstone_vector) if local_vector is not None else tombstone_vector
        )
        await self._metadata_repo.save_file_metadata(
            FileMetadata(
                file_path=relative_path,
                version_vector=merged,
                last_modified=datetime.now(UTC),
                is_deleted=True,
            )
        )
        logger.info(
            "remote_delete_applied" if not already_deleted else "remote_delete_idempotent",
            relative_path=relative_path,
            device_id=self._device_id,
        )
        reason = APPLIED if not already_deleted else ALREADY_DELETED
        if self._ack_store is not None and self._device_id is not None:
            try:
                await self._ack_store.record_ack(relative_path, self._device_id, reason)
            except Exception as e:  # noqa: BLE001 — bookkeeping must not break the deletion
                logger.warning(
                    "tombstone_self_ack_record_failed",
                    relative_path=relative_path,
                    error=str(e),
                )
        return True, reason
