# ADR 0032: Resumable Transfers

**Status:** Accepted
**Date:** 2026-12-04

## Context

A push is fire-and-forget: `SyncFileUseCase.push` streams a file's
chunks over one short-lived TCP connection per chunk
(ADR-0017/0023), and `ReceivePushedFilesUseCase` (ADR-0026) assembles
them into a sibling temporary file that is renamed into place only
once every declared chunk has arrived. The design is deliberately
atomic — a half-transferred file never appears at its real path —
but it is also all-or-nothing:

- If the connection drops (laptop sleeps, Wi-Fi roams, the peer
  restarts mid-file), the receiver keeps assembling until
  `partial_timeout_seconds` (300 s) expires, then **discards the
  temporary file and all bookkeeping**. Every byte received so far
  is thrown away.
- The sender's orchestrator retries (the sync loop re-runs
  `sync` every poll interval), but the retry re-computes its delta
  against the receiver's *committed* manifest, which was never
  updated — so **every chunk is re-transferred from zero**.

For a 2 GiB file over a flaky link, that means the wire carries the
same gigabytes again and again, and a receiver that already holds 80%
of a file still ends up with nothing. The orchestrator already
retries; what is missing is that **retries restart instead of
resume**.

## Decision

Three coordinated pieces, all additive on the wire — no protocol
version bump, no new packet types, and peers that do not participate
behave byte-for-byte as before.

### 1. The sender declares what it is sending

Every chunk payload gains two optional msgpack keys, always sent
together:

- `manifest_fingerprint` — a deterministic SHA-256 over the
  *complete* manifest of the file being pushed (chunk index, offset,
  size, digest, in index order, plus total size). Two pushes with the
  same fingerprint describe byte-identical file layouts.
- `push_id` — a fresh UUID per `push()` call, identifying one
  *attempt*: one sender's run of `UploadChunksUseCase.execute`.

The receiver uses the fingerprint to decide whether an arriving push
continues work it already holds, and the push id to reason about
completeness per attempt. A payload with one key but not the other is
treated as legacy (see below): resume requires *both*.

### 2. The receiver parks progress instead of discarding it

`ReceivePushedFilesUseCase` gains an optional
`PartialTransferRegistry` — a small JSON file under the storage
directory, written through atomically on every accepted chunk. For
fingerprinted pushes it records, per relative path: the fingerprint,
the indices (and digests) received so far, the merged version vector,
the partial file's path and size, the destination's stat fingerprint
(mtime ns + size, taken when the partial was seeded), and a wall-clock
`updated_at`.

- **Resume**: an arriving chunk whose fingerprint matches the parked
  record continues the same partial. Duplicate indices — chunks the
  receiver already holds — are acknowledged but *not rewritten*; the
  receiver-side disk work of a retry is proportional to what is
  actually missing.
- **Mismatch**: a push with a different fingerprint (the file changed
  on the sender between attempts) discards the stale partial and
  seeds a fresh one. A partial is never mixed across layouts.
- **Mode purity**: a pending assembly belongs to exactly one mode —
  fingerprinted or legacy. An arriving push of the other mode resets
  it, so neither path's completeness rule can be subverted by the
  other.
- **Restart**: on startup the receiver restores parked records after
  validating them (path re-resolved inside the sync root, partial
  file present with the recorded size); anything inconsistent is
  discarded. Shutdown parks fingerprinted assemblies; legacy ones are
  discarded exactly as before.
- **Hygiene**: parked records older than
  `storage.resume_retention_days` (default 7; `0` disables the whole
  feature) are swept with their partial files. The short
  inactivity timeout now applies only to legacy pushes.

**Completeness per attempt.** Finalization for a fingerprinted push
counts arrivals *within the current attempt* (identified by
`push_id`; a new id resets the count, duplicates included in the
count) and commits when the attempt's declared `total_chunks` have
all arrived. Counting per attempt — rather than against the union of
everything ever received — is what makes retries safe: a retry that
sends a *filtered* subset (see below) would otherwise never reach the
union's total, and a retry counted against a stale union could
finalize with a hole. The fingerprint match guarantees a retry
re-declares the same chunk set as the interrupted attempt, so the
union is complete exactly when the attempt is.

**Destination guard.** A fingerprinted assembly commits only if the
destination file is unchanged since the partial was seeded (same
mtime ns and size). This converts a pre-existing race — a pull or a
local edit landing on the destination while a push is in flight, so
the partial's seed goes stale and the commit would interleave two
versions' bytes — into a refused push with a `push_refused_
destination_changed` log line. The sync loop reconciles on the next
pass. The guard runs at finalize time, costs one `stat`, and needs no
locks.

### 3. The sender skips what the receiver already has

The manifest response gains an optional partial inventory — the
fingerprint and received indices of any parked assembly for the
requested file — served from the receiver's registry through a
provider injected into `TcpManifestExchangeTransport`. A sender whose
own fingerprint matches the reported one filters its upload plan by
index and re-transmits only the chunks that are actually missing;
this is the piece that turns "the receiver kept its progress" into
"the wire carries only the missing bytes". The fingerprint comparison
is what keeps the filter honest: an inventory from a different layout
is ignored. If filtering would leave nothing to send (an inventory
that covers the entire plan — possible only from stale or hostile
state), the sender falls back to the unfiltered plan rather than
silently sending nothing: an assembly that never receives another
chunk would otherwise park forever.

## Alternatives considered

**Persist the receiver's baseline manifest progressively** (update
the committed manifest as chunks arrive, so plain delta diffing sees
the progress): a manifest is the *committed* file's description;
serving one for a partial would lie to every other consumer of the
store — direction resolution, `status`, pulls — and the delta
calculator matches by hash across the whole baseline, which cannot
express "present in a temporary file, at these offsets". Rejected.

**A dedicated progress request/response** ("which chunks do you
hold?") instead of extending the manifest response: a second round
trip per push, a new packet type, and a new port method — all to learn
something the manifest exchange already answers. The inventory rides
the exchange every push already performs. Rejected as more protocol
surface for the same information.

**Receiver-side only resume** (keep the partial, skip duplicate
writes, no inventory): preserves disk progress but still re-transfers
every byte on the wire — the exact cost "flaky links" was supposed to
avoid. Rejected as half the feature.

**An ack protocol** (receiver acknowledges each chunk; sender drops
them from the plan): the receiver's inventory *is* the ack, batched
into an exchange the sender already makes; per-chunk acks would add a
message per chunk to a protocol whose unit of work is one
connection per chunk, and ack loss would need its own reconciliation.
Rejected as strictly more traffic for the same knowledge.

## Consequences

- Retries continue instead of restart: a transfer interrupted at N%
  resumes with only the missing (100−N)% on the wire, across
  timeouts, daemon restarts, and peer reboots, within the retention
  window.
- The wire additions are optional keys on existing payloads. A peer
  that never sends a fingerprint gets today's behaviour exactly
  (fresh assembly, 300 s idle discard, unfiltered pushes); a sender
  talking to such a peer is unaffected — the inventory is absent, so
  nothing is filtered.
- `send_chunk`'s signature grew two keyword-only parameters with
  defaults, so existing and third-party transport implementations
  keep compiling; the two in-repo adapters and the bandwidth
  decorator pass them through.
- Resume never weakens verification: every arriving chunk — resumed
  or not — is still hash-checked against the digest the sender
  declared before a byte is written (ADR-0027), and the completeness
  rule still refuses a commit until one attempt's full declaration
  has arrived.
- Known trade-offs, unchanged in kind from pre-0032 behaviour: two
  senders pushing the same path interleave into one assembly (same
  fingerprint converges; different fingerprints discard each other's
  partials); a parked commit is refused if the destination changed
  underneath it. What resume changes is the *window* (days, not
  seconds) — the destination guard is what keeps the wider window
  safe.
- What remains out of scope: resuming the *pull* direction
  (request/response pulls already re-diff cheaply and write directly;
  a torn pull self-heals on the next pull), resuming across chunk
  layout changes (a changed file is a new fingerprint and starts
  fresh — delta computation already limits that cost), and resuming
  individual chunk uploads mid-chunk (chunks are the unit of
  atomicity; a 4 MiB chunk is re-sent whole).
