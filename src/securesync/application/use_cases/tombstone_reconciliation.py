"""Use case: prune tombstones every peer has acknowledged (ADR-0030).

ADR-0028 gave deletions real reach: a tombstone propagates to every
online peer and to every peer that comes online later. The cost is
that the tombstone rows themselves live forever — one metadata row per
deleted path, for the lifetime of the database. This module closes
that loop with a periodic reconciliation pass that deletes a tombstone
once two conditions hold:

1. **Every holder is accounted for.** Each device that matters has
   confirmed it holds no copy of the file — the peers this device
   knows about (`PeerRepository`), plus this device itself. The
   confirmations are the acknowledgements ADR-0028's exchange already
   produces: a peer that answers ``applied`` or ``already_deleted``
   demonstrably holds no content, and a device records the same
   acknowledgement for itself when it applies (or creates) a
   tombstone. A peer with no acknowledgement — offline since before
   the deletion, or one whose notification failed — keeps the
   tombstone alive. So does a peer that *refused* (``local_newer``,
   ``concurrent_edit_kept``): it still holds a live copy by policy, so
   the deletion is superseded for it, not settled.

2. **The deletion has aged past the retention window.** The youngest
   acknowledgement — including this device's own — must be older than
   ``retention_days``. Age is measured from the acknowledgements, not
   from the tombstone's ``last_modified``, because the receiving side
   re-saves its tombstone (merging lineage) every time a peer
   re-propagates the deletion at discovery; a busy swarm would keep a
   ``last_modified``-aged tombstone young forever. First-write-wins
   acknowledgement timestamps are stable, so the clock starts when the
   deletion actually settled and never recedes.

The retention window is what makes the pass safe across daemon
restarts (the peer repository is in-memory, so a fresh process only
knows about peers discovered since startup — a tombstone with only a
self-acknowledgement still waits out the full retention period). What
retention *cannot* protect against is a peer that stays offline longer
than the window and still holds a pre-deletion copy: once the
tombstone is pruned, that peer's stale push looks like an ordinary
content sync and the file resurfaces. That residual risk is inherent
to pruning at all — raising ``tombstone_retention_days`` widens the
margin, and ``0`` disables pruning entirely, restoring the 1.8
behaviour of keeping every tombstone forever.

Nothing here is on the sync path. The pass runs on its own interval,
touches only rows that already satisfy both conditions, and one
unexpected row failing to prune is a log line, not an outage.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog

from securesync.domain.metadata import MetadataRepository, TombstoneAckRepository
from securesync.domain.networking import PeerRepository

logger = structlog.get_logger()


@dataclass(frozen=True, slots=True)
class TombstoneReconciliationReport:
    """What one pass found, for logging and tests.

    Attributes:
        examined: How many tombstone rows the pass looked at.
        pruned: Paths whose tombstone (and acknowledgement rows) were
            deleted.
        pending_waiting_for_peers: Tombstones one or more required peers
            have not acknowledged.
        pending_retention: Fully-acknowledged tombstones younger than
            the retention window.
        disabled: Whether pruning is switched off (``retention_days``
            of ``0``) — nothing is ever pruned in this state.
    """

    examined: int = 0
    pruned: list[str] = field(default_factory=list)
    pending_waiting_for_peers: int = 0
    pending_retention: int = 0
    disabled: bool = False


class ReconcileTombstonesUseCase:
    """Periodically prunes fully-acknowledged, retention-aged tombstones (ADR-0030).

    Args:
        metadata_repo: Where the tombstone rows live.
        peer_repository: The peers this device knows about. Every one
            of them must hold an acknowledgement before a tombstone may
            be pruned — a peer discovered *after* the pruning also
            joins this set on later passes, and since it is only
            offered the tombstone (and can only acknowledge it) at
            discovery, its fresh acknowledgement is what keeps a
            just-told peer's tombstone around.
        ack_store: The recorded acknowledgements (peers' plus this
            device's own).
        device_id: This device's identity; its own acknowledgement is
            required alongside every peer's. ``None`` (test wiring)
            skips the self-requirement.
        retention_days: Minimum age of the *youngest* acknowledgement
            before a fully-acknowledged tombstone may be pruned. ``0``
            disables pruning entirely.
        now: Clock, injectable for tests.
    """

    def __init__(
        self,
        metadata_repo: MetadataRepository,
        peer_repository: PeerRepository,
        ack_store: TombstoneAckRepository,
        device_id: str | None,
        retention_days: int = 30,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        """Initialize with the stores and policy the pass enforces."""
        self._metadata_repo = metadata_repo
        self._peer_repository = peer_repository
        self._ack_store = ack_store
        self._device_id = device_id
        self._retention_days = retention_days
        self._now = now or (lambda: datetime.now(UTC))

    async def reconcile_once(self) -> TombstoneReconciliationReport:
        """Run one pass over the tombstone rows; return what it did.

        One row failing to prune (storage error, row vanished mid-pass)
        is logged and skipped — the next pass retries it.
        """
        if self._retention_days <= 0:
            return TombstoneReconciliationReport(disabled=True)

        tombstones = [f for f in await self._metadata_repo.list_all_files() if f.is_deleted]
        required: set[str] = {peer.device_id for peer in await self._peer_repository.list_all()}
        if self._device_id is not None:
            required.add(self._device_id)

        cutoff = self._now() - timedelta(days=self._retention_days)
        pruned: list[str] = []
        waiting = 0
        within_retention = 0

        for tombstone in tombstones:
            path = tombstone.file_path
            try:
                acks = await self._ack_store.acks_for_path(path)
            except Exception as e:  # noqa: BLE001 — one unreadable row must not end the pass
                logger.warning(
                    "tombstone_reconcile_ack_lookup_failed", relative_path=path, error=str(e)
                )
                continue

            waiting_for = sorted(required - set(acks))
            if waiting_for:
                waiting += 1
                logger.debug(
                    "tombstone_kept_waiting_for_peers",
                    relative_path=path,
                    waiting_for=waiting_for,
                )
                continue

            youngest_ack = max(acks.values(), key=lambda ack: ack.acked_at).acked_at
            if youngest_ack > cutoff:
                within_retention += 1
                logger.debug(
                    "tombstone_kept_within_retention",
                    relative_path=path,
                    youngest_ack_age_days=(self._now() - youngest_ack).total_seconds() / 86400,
                )
                continue

            try:
                await self._metadata_repo.delete_file_metadata(path)
                await self._ack_store.forget_path(path)
            except Exception as e:  # noqa: BLE001 — one failed prune must not end the pass
                waiting += 1
                logger.warning("tombstone_reconcile_prune_failed", relative_path=path, error=str(e))
                continue

            pruned.append(path)
            logger.info(
                "tombstone_pruned",
                relative_path=path,
                acknowledged_by=sorted(acks),
                age_days=(self._now() - youngest_ack).total_seconds() / 86400,
            )

        if pruned:
            logger.info(
                "tombstone_reconciliation_finished",
                examined=len(tombstones),
                pruned=len(pruned),
                waiting_for_peers=waiting,
                within_retention=within_retention,
            )
        return TombstoneReconciliationReport(
            examined=len(tombstones),
            pruned=pruned,
            pending_waiting_for_peers=waiting,
            pending_retention=within_retention,
        )

    async def run_forever(self, interval_seconds: float) -> None:
        """Reconcile every ``interval_seconds`` until the task is cancelled.

        The cancellation *is* the stop signal — the same convention
        every background loop in this application uses (see
        `main.py`'s `bootstrap`). The pass runs first, so a freshly
        started daemon reconciles immediately instead of waiting out
        the first interval, and one failing pass never ends the loop.
        """
        while True:
            try:
                await self.reconcile_once()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 — the loop must survive its own bugs
                logger.error("tombstone_reconciliation_pass_failed", error=str(e))
            await asyncio.sleep(interval_seconds)
