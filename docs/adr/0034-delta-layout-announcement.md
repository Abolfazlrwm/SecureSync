# ADR-0034: Delta placement — the hash/offset gap, layout announcement and verification

Date: 2026-12-04

## Status

Accepted

## Context

ADR-0033 shipped content-defined chunking as an opt-in strategy, and
its value proposition is a property of its boundaries: they follow the
bytes. An insertion near the start of a file shifts every byte behind
it, but the content-defined cut points shift with the content, so the
chunks behind the edit keep their exact byte ranges — their content,
and therefore their SHA-256 digests, stay identical while their
offsets all move by the insertion's length.

Delta sync (ADR-0009) matches chunks by digest. That combination is
where the two features quietly conflicted: "the peer already holds a
chunk with this digest" no longer implies "the peer holds those bytes
at the offset the pushed layout assigns them". The push receiver
(ADR-0026) fills the unsent regions of a file by seeding a scratch copy
from its existing file and overwriting the chunks that arrive at their
declared offsets. Under fixed-size chunking the seed shortcut is safe
by accident — an offset shift implies a content change at every
boundary, so a shift means every shifted chunk re-sends and the seed's
offsets stay truthful. Under content-defined chunking the seed shortcut
is unsound exactly when CDC works best: the edit shifts offsets while
digests survive, the sender omits the shifted chunks by digest, the
receiver seeds its old bytes, and the committed file is new content
sitting on top of stale bytes — the file grows by the insertion's
length while everything behind the edit sits `insert_length` bytes
early. Silently, with checksums that never cross the wire.

The same gap exists on the pull side, where the requester matches the
peer's manifest against its own by digest, fetches only the missing
hashes, and (before this ADR) wrote them into the live file at the
peer's offsets. Both failures were reachable in the 1.10.0 candidate
with a CDC-configured daemon and a length-changing edit; no test caught
them because every integration test used fixed-size chunks and
same-length edits.

Two secondary weaknesses surfaced while fixing the primary one:

- Pull assembled into the live file, so an interrupted or failed pull
  left a half-written file — a guarantee pushes have had since
  ADR-0026, pulls never got.
- Neither direction ever verified the assembled result against the
  digests the two manifests declared; correctness rested entirely on
  offset arithmetic being right.

## Decision

Four coordinated changes, all back-compatible on the wire:

**1. The sender announces its layout before a filtered push.** The
manifest exchange request (the same round trip a push already makes to
learn what the peer holds, ADR-0021) now carries an optional
`announced_fingerprint` + `announced_layout`: the complete manifest the
sender intends to push. A peer that understands the announcement
validates it (bounded entry count and byte sizes mirroring the push
receiver's `PushLimits`, contiguous layout from offset 0, SHA-256
digests on every entry, and the declared fingerprint matching
`collection_fingerprint` of the layout itself), stores it in a bounded,
expiring in-memory store, and answers with `layout_ack`. The
announcement replaces the collection's local source path with the
relative path — a peer must not learn this machine's absolute paths.

**2. The sender filters by the peer's answer.** With an
acknowledgement, delta filtering stays hash-only (ADR-0009): the
receiver can place held content, so reuse-by-digest is sound. Without
one — an older release, a refused or oversized announcement — the
sender falls back to `DeltaCalculator.compute(..., require_same_offset=
True)`: a chunk only counts as held when the peer's manifest has the
same digest at the same offset. Correctness never depends on the peer's
version; only bytes-on-the-wire do.

**3. The receiver places and verifies.** A fingerprinted push whose
fingerprint matches an announced layout is assembled against that
layout. Arriving chunks are written into an *unseeded* scratch at the
sender's offsets. At finalize, every omitted chunk's bytes are placed
from a pristine source — the read-only destination, at the offset the
receiver's own baseline assigns that digest — and the assembled image
is verified hash-for-hash against every digest the layout declared
before `commit_partial` may run. Placement and verification share one
`FileReconstructor.assemble_image` primitive (streamed, bounded blocks,
multi-source) with the pull side. Seeding the scratch and trusting its
offsets — the corrupting shortcut — is gone from the layout path
entirely; the legacy seed-and-overwrite path remains only for pushes
that never announced a layout.

**4. Verification everywhere.** Pulls now assemble into a scratch too
(never the live file), place reused chunks from the read-only local
file, and verify the whole image against the peer's manifest digests
before committing. A pull that cannot prove itself refuses instead of
writing a subtly wrong file.

### Compatibility

| Sender | Receiver | Wire behavior |
| --- | --- | --- |
| 1.10 (announces) | 1.10 (acks) | hash-only filtering; layout-mode placement + verification |
| 1.10 (announces) | 1.9 (ignores) | no ack → sender filters by digest *and* offset; legacy seed assembly (safe: same-offset omission) |
| 1.9 (no announcement) | 1.10 | no layout → legacy seed assembly, exactly the 1.9 behavior |
| hostile announcement | 1.10 | validation refuses; no ack; sender falls back |

Parking and resume (ADR-0032) compose: the parked record gains an
optional `layout_assembled` flag. A restored layout-mode partial
re-looks-up its layout; if the announcement expired while the daemon
was down, the partial is discarded rather than committed on
nobody-remembered offsets, and the sender's next attempt starts fresh.
Legacy (pre-0034) records — no flag — resume unchanged.

### Known limitations

The legacy seed-and-overwrite path is kept for unacknowledged senders,
and it retains a pre-1.9.0 weakness this ADR does not fix for them: a
1.9.0 sender filters by digest alone, so a file with *duplicate content
chunks* (the same digest at two offsets) can still omit a chunk the
receiver holds at a different offset. Fixed boundaries make this
require an exact 4 MiB-aligned block repetition, which is why it has
never surfaced; the honest statement is that full safety for
duplicate-content files arrives with announcing senders, and 1.10
senders against 1.10 receivers get it.

## Consequences

- A length-changing edit under content-defined chunking now moves only
  the edited region on the wire in both directions, and the receiver's
  copy is verified byte-exact — the numbers ADR-0033 claimed are now
  properties of the actual sync path, reproducible through real TCP
  (`tests/integration/test_cdc_delta_sync.py`).
- Every committed file — pushed or pulled, layout-mode or not — is
  either provably matching its declared digests or not committed. The
  verification costs one hash pass over the file on the receiving side
  (SHA-256 at ~1 GB/s; bandwidth was always the bottleneck).
- The exchange protocol gained three optional msgpack keys
  (`announced_fingerprint`, `announced_layout`, `layout_ack`), all
  ignored by older peers; no version bump, no negotiation round trip
  beyond the response key.
- `SyncFileUseCase` gained a required `ChunkHasher` (pull-side
  verification) and `FileReconstructor` gained `assemble_image` and a
  `seed` flag on `begin_partial`; both ports had exactly one production
  implementer to update.
- Rejected alternative: matching by (digest, offset) unconditionally
  (Option "D"). It is protocol-free and safe, but it re-sends every
  chunk behind a length-changing edit — which would have made
  ADR-0033's headline benefit (11.5% re-sent on an insert-at-start
  versus 100% for fixed boundaries) false on the wire. Shipping a
  feature whose advertised numbers only hold in a benchmark was the
  outcome this decision exists to avoid.
