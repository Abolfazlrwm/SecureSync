# ADR 0028: Delete Propagation — the Receiver Decides

**Status:** Accepted
**Date:** 2026-12-03

## Context

Deleting a file on a watched device recorded a local tombstone
(`SyncOrchestrator.mark_file_deleted`): the daemon stopped re-pushing
the file, but every peer kept its copy forever, and the deleting
device served the file's stale chunk manifest to anyone who asked. The
docs disclosed this honestly — README's Known Limitations, ROADMAP's
"Next up" — but it remained the largest gap between what a sync tool
should do and what this one did.

Propagating a deletion is not "just send an unlink". Three questions
had to be answered first:

1. **Who decides whether a deletion applies?** The sender knows only
   its own tombstone vector; the receiver holds its own lineage for
   the file, which is the only complete picture of "did I edit this
   after they deleted it?".
2. **What beats what?** A deletion and a concurrent edit are the
   classic modify/delete conflict. Choosing last-writer-wins on the
   wire means a delete can erase work someone did.
3. **Which back doors resurrect a file?** The tombstone guards
   `mark_file_deleted`'s own auto-push, but three other paths could
   still bring the content back: the deleting device's stale chunk
   manifest (a peer pulling or requesting a manifest gets the deleted
   bytes), a peer pushing its older copy to the deleter (the push
   receiver would happily reconstruct it), and a peer that was offline
   during the deletion and never learns about it at all.

## Decision

### 1. A new wire message: `FILE_DELETE` (0x13)

`ManifestExchangeTransport` gains `notify_delete(peer, relative_path,
tombstone_vector) -> DeleteAcknowledgement`, implemented over the
existing encrypted, session-authenticated manifest exchange channel
(same `SecureChannel`, same length-prefixed msgpack framing, same
manifest port). The request carries the relative path and the sender's
tombstone `VersionVector`; the response is
`{deleted: bool, reason: str}` — an acknowledgement for the sender's
log, sent *after* the receiver has already committed its decision, so
the log line reflects what actually happened rather than what was
requested.

A deletion notification travels on a session that the handshake
already authenticated (ADR-0019/0020); an unauthenticated peer cannot
send one. The path is resolved through the same `resolve_within` guard
as manifests and pushed chunks (ADR-0027) *before* the handler sees
it, and a directory path is refused — a delete notification is never
recursive.

### 2. The receiver decides — `RemoteDeleteApplier`

The application-layer handler owns the whole policy. With `T` the
sender's tombstone vector and `L` the receiver's recorded lineage:

| Situation | Decision | Reason token |
|---|---|---|
| `T` empty (no causal claim) | refuse | `unversioned_delete_refused` |
| `L` concurrent with `T` | refuse, keep the edit | `concurrent_edit_kept` |
| `L` strictly dominates `T` (edited after the delete) | refuse, keep the edit | `local_newer` |
| `T` dominates `L`, or no `L`, or already tombstoned | apply | `applied` / `already_deleted` |
| path resolves to a directory | refuse | `path_is_directory` |

An edit is never destroyed by a delete it does not descend from.
Concurrent edit + concurrent delete both survive; the user reconciles
manually. This is deliberately data-loss-averse — the alternative
(last-writer-wins on the wire for delete-vs-edit) deletes work
someone did, and a transfer tool should not do that silently.

Applying means: record the path in the echo-suppression registry
*before* the unlink (the watcher must not mistake the removal for a
user edit and re-propagate it — see the registry's docstring), unlink
the file (`missing_ok` closes the exists-then-unlink race), drop its
chunk baseline, and save a tombstone whose vector is
`merge(L, T)` with **no bump of the receiver's own counter** — this
device did not change the file, it acknowledged a deletion. A bump
would make the original author's later re-creation of the file look
concurrent with its own delete.

### 3. Three resurrection back doors, closed

* **The deleting device's stale manifest**: `mark_file_deleted` now
  discards the file's cached chunk baseline, so a tombstoned file
  answers manifest requests with `found: false` instead of serving
  deleted content.
* **A peer pushing its older copy to the deleter**:
  `ReceivePushedFilesUseCase._finalize` refuses content for a locally
  tombstoned file unless the incoming vector *strictly dominates* the
  tombstone (an edit made causally after the delete — which clears the
  tombstone). Ambiguity never beats a deletion: a push without a
  version vector, an equal vector, and a concurrent vector are all
  refused, and the partial is aborted before the destination is ever
  touched.
* **The offline peer**: `SyncOrchestrator._auto_push_known_files`
  propagates tombstones to a newly discovered peer alongside content,
  so a device that comes online after the deletion happened still
  learns about it — the tombstone persists in the metadata store
  precisely so this is possible.

### 4. Echo suppression on the deleting-and-receiving side

The watcher's `DELETED` event for a file this device removed *because
a peer told it to* is suppressed through `received_files`, the same
registry the push receiver and pull path use. Without it, applying a
peer's deletion would bump the local counter over the acknowledged
vector and broadcast the deletion back to its author.

## Alternatives considered

**Sender-side comparison** (request the peer's manifest, compare
vectors, then send a "you must delete" order): two round trips where
one suffices, and the sender reasons from incomplete information — it
cannot see edits the receiver made since its own last sync. Rejected.

**Tombstone in the manifest exchange** (report `deleted: true` on the
manifest response and let the direction resolver handle it): the
resolver decides push/pull/conflict per file from manifests; teaching
it about deletions would make `pull` fetch nothing while a *push*
still overwrote the tombstone — the resurrection questions above stay
unanswered, just further from where they're answered. Rejected; the
explicit message keeps the decision at the side that can make it.

**Re-sync on refusal** (sender pulls the refusing peer's newer edit
immediately): correct-looking, but it turns a delete notification
into a bidirectional negotiation and can resurrect on a third peer
that answered "applied" a moment earlier. The refusing peer keeps its
edit; the deleter keeps its tombstone; both states are honest and the
next full sync (discovery-driven, ADR-0023/0024) reconciles them
through the normal direction resolver. Deferred.

## Consequences

- A deletion propagates to every online peer at delete time, and to
  peers that join later at discovery time. A peer that edits the file
  after (or concurrently with) the deletion keeps its copy.
- The wire protocol gains one message type; older peers without a
  delete handler answer `no_delete_handler` and are skipped — the
  exchange is version-tolerant rather than version-gated.
- Tombstones now grow unboundedly in the metadata store (they always
  did; propagation makes them matter more). A periodic
  reconciliation/garbage-collection pass is roadmap work, not a
  correctness gap. *(Since resolved: [ADR-0030](0030-tombstone-reconciliation.md)
  implements that periodic pass, with holder acknowledgements and a
  retention window.)*
- What remains deliberately out of scope: pulling *from* the deleting
  device during the one-shot window is unaffected (its manifest is
  gone, so the pull transfers nothing and the copy stays until the
  tombstone reaches that peer); conflicts are still last-writer-wins
  for edit-vs-edit (ADR-0024).
