# ADR 0030: Tombstone Reconciliation — Pruning What Every Holder Acknowledged

**Status:** Accepted
**Date:** 2026-12-03

## Context

ADR-0028 gave deletions real reach: a tombstone propagates to every
online peer at delete time and to every peer that comes online later
at discovery time. The cost of that correctness is one metadata row
per deleted path, kept forever — the row is what stops the daemon
from re-pushing the file, what stops the push receiver from accepting
stale content for it, and what gets offered to late joiners. ROADMAP
has carried this as "correctness is unaffected; storage is the only
cost" since 1.8. On a long-lived swarm where users rename, reorganize,
and clean up, the tombstone table only ever grows.

Pruning a tombstone is safe exactly when the reason for keeping it is
gone. The tombstone exists to answer one question: "does anyone still
hold content for this path?" ADR-0028's exchange already produces the
answer — every delete notification is acknowledged with a reason, and
`applied`/`already_deleted` both mean the answering peer demonstrably
holds no copy. That evidence is currently logged and dropped.

Two traps make the obvious designs wrong:

1. **Age from the tombstone's `last_modified` recedes forever.** The
   receiving side re-saves its tombstone (merging lineage) every time
   the deletion is re-propagated at discovery — in an active swarm
   that is every peer-discovery pass, so a busy tombstone never ages.
2. **"Every peer has acknowledged" is unknowable across restarts.**
   The peer repository is in-memory; after a daemon restart the
   process knows only the peers discovered since startup. A rule
   keyed on the current peer set alone would prune aggressively the
   moment the daemon restarts.

## Decision

### 1. Acknowledgements are recorded, with first-write-wins timestamps

A new port, `TombstoneAckRepository` (SQLite table
`tombstone_acks`, same database file as the metadata store), records
one row per `(file_path, peer_id)`:

- the **sender** records a peer's `applied`/`already_deleted`
  acknowledgement when `PropagateDeletionUseCase` receives it — at
  delete time and again at every discovery-time propagation;
- a device records **itself** when it creates a tombstone
  (`SyncOrchestrator.mark_file_deleted`) or applies one
  (`RemoteDeleteApplier`) — it demonstrably holds no copy.

`INSERT OR IGNORE`: the *first* confirmation's timestamp survives.
Re-confirmations are ignored by design — the timestamp marks when the
deletion settled for that holder, and a swarm that keeps
re-acknowledging a tombstone must not push its prune date into the
future. Refusals (`local_newer`, `concurrent_edit_kept`,
`path_is_directory`, `unversioned_delete_refused`, `unsafe_path`) are
never recorded: a peer that refused still holds content by policy, and
its absence from the ack table is precisely what blocks pruning.

### 2. The reconciliation pass prunes on two joint conditions

`ReconcileTombstonesUseCase.reconcile_once()` runs on a periodic task
(wired in `bootstrap`, cancelled with the other background loops) and
prunes a tombstone only when:

1. **every required holder has acknowledged** — the union of the
   peers in `PeerRepository` and this device itself. One missing ack
   (offline peer, failed notification, refusing peer) keeps the
   tombstone;
2. **the youngest acknowledgement is older than
   `storage.tombstone_retention_days`** (default 30). Age measured
   from acknowledgements is stable, so the clock starts when the
   deletion actually settled.

Pruning deletes the metadata row and the path's ack rows together, so
a later re-deletion of the same path starts clean. The pass reports
what it did (`examined`, `pruned`, pending counts) to the structured
log; one failing row is a log line, not an outage, and the next pass
retries it.

### 3. Retention is the cross-restart safety margin

The retention floor covers the gap the peer set cannot: after a
restart the process only knows its newly discovered peers, so a
tombstone with just its self-acknowledgement still waits out the full
retention period before it may be pruned. `storage.tombstone_
reconcile_interval_s: 0` disables the pass and
`storage.tombstone_retention_days: 0` disables pruning — each
restores the 1.8 behaviour of keeping every tombstone forever.

## The residual risk, stated plainly

Pruning trades a bounded storage cost for a bounded correctness
window: **a peer that stays offline longer than the retention window
and still holds a pre-deletion copy may re-sync that copy after the
tombstone is pruned**, and the file resurfaces. Once the tombstone is
gone the stale push looks like an ordinary content sync; the version
vectors cannot detect a deletion that is no longer recorded anywhere.
This is inherent to pruning at all — no acknowledgement scheme can
cover a holder the device cannot currently see. The knobs are the
answer: raise the retention window to widen the margin, or disable
pruning to keep tombstones forever. Documented here and in
`docs/configuration.md` rather than hidden.

## Alternatives considered

**Age-only GC** (prune tombstones older than N days regardless of
acks): simpler, and identical in the cross-restart case, but it prunes
while a live holder is known to still hold content — a peer that
refused (`local_newer`) or never answered is exactly the situation the
ack evidence exists to detect. Rejected: the evidence is already being
produced; ignoring it is strictly worse.

**Quorum broadcast** (when one device has collected all acks it
tells every peer "this tombstone is finalized"): lets receivers prune
without collecting their own acks, at the cost of a second wire
message and a third state to keep consistent across restarts. Every
device already propagates tombstones to every peer it meets
(ADR-0028's discovery-time propagation), so each device collects its
own evidence with zero new wire traffic. Rejected as redundant.

**Compact delete-marks** (fold pruned tombstones into one
per-device high-water vector instead of deleting): keeps
resurrection protection forever at ~one small row per deleted path —
but that is still unbounded growth, now spread over a more obscure
schema. The retention window bounds the same risk more legibly.
Deferred unless the residual risk proves to matter in practice.

## Consequences

- Tombstone storage becomes bounded in practice: a fully-acknowledged
  deletion prunes 30 days after it settled (defaults), so the table
  tracks *recently* deleted paths, not all of them.
- The metadata store gains one additive table on next connect
  (`CREATE TABLE IF NOT EXISTS`); existing databases migrate by
  simply starting the daemon.
- The daemon gains one periodic task, off the sync path — a slow pass
  cannot delay a push, a pull, or a watcher event.
- Ack recording is best-effort everywhere: a wedged ack store logs a
  warning and the deletion still completes. The 1.8 behaviour
  (logging-only, no ack store) remains available by wiring `None`,
  which is what the minimal test wiring uses.
- What remains deliberately out of scope: durable peer repositories
  (which would tighten the cross-restart gate beyond retention), and
  gossiping acknowledgements between peers.
