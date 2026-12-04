# ADR-0033: Content-defined chunking as an opt-in strategy

Date: 2026-12-04

## Status

Accepted

## Context

[ADR-0007](0007-chunking-strategy-as-a-pluggable-port.md) defined the
`ChunkingStrategy` port with exactly one implementation,
`FixedSizeChunkingStrategy`, and named content-defined chunking as the
motivating future adapter. The roadmap carried it under "out of scope"
from the first release: plain SHA-256 per chunk is correct, and fixed
boundaries are free to compute.

The cost of fixed boundaries is *shift sensitivity*. A chunk's identity
is its content, but its extent is its absolute offset: a 1 KiB header
inserted at a file's start moves every byte after it, so every
boundary lands in different bytes, every chunk's hash changes, and the
next sync re-sends the whole file — even though most of its bytes sit
unchanged on the peer. The same applies to a rename-with-edit of a
logs file that grows at the top. Delta sync (ADR-0009) can only skip
chunks whose boundaries survived, and with fixed boundaries almost
none do.

A second consideration forced a decision now rather than later:
SecureSync's own test suite and demo regularly exercise
edit-and-resync workloads, and each one pays the full-file re-send.
The port existed; the only missing piece was the adapter, and the
strategy's single abstract method (`next_cut`) was designed for
exactly this streaming decision.

## Decision

Add `ContentDefinedChunkingStrategy` (infrastructure), a FastCDC-style
content-defined chunker, and wire it behind new configuration keys.
`fixed` remains the default; content-defined chunking is opt-in per
deployment.

The mechanics, briefly:

- A 64-bit *gear hash* rolls over the stream: `fp = ((fp << 1) +
  GEAR[byte]) mod 2^64`, one table lookup, one shift, one add per
  byte. The gear table is expanded at import time from a fixed seed
  via splitmix64 — every machine derives the identical table, so
  chunking is a pure function of the bytes and two peers chunk the
  same content identically without coordinating. splitmix64 rather
  than xorshift because the boundary masks test individual *low*
  bits and xorshift's low bits are its weakest.
- *Normalized chunking* (FastCDC, Xia et al. 2015), rescaled:
  `min = avg/4`, `max = avg*4`; no cuts below `min`; from `min` to
  `avg` the fingerprint is tested against a mask one bit shorter than
  `log2(avg)` (twice-target cut probability, keeping chunks near the
  target); from `avg` to `max` against a mask three bits longer
  (one-eighth probability, letting long runs survive); `max` is a
  hard cut.
- The strategy keeps rolling state across `next_cut` calls (bytes are
  hashed exactly once) and resets at every cut. A defensive guard
  re-synchronizes if a call ever arrives with a buffer shorter than
  the consumed count — impossible within one chunk, so it means stale
  state from an abandoned chunk — rather than produce boundaries that
  skipped bytes.

Configuration: `storage.chunking_strategy: fixed | content-defined`
and `storage.cdc_avg_chunk_size` (power of two, 64 KiB–16 MiB,
default 1 MiB). Both the daemon and the one-shot CLI build their
strategy through one factory (`build_chunking_strategy`) so the two
paths cannot drift.

## Alternatives considered

- **Merkle tree chunk verification** (the other roadmap candidate):
  orthogonal — it changes how chunks are *verified*, not where they
  *end*. It would not have moved a single byte of the shift problem.
- **Rabin / rollsum variants**: same class of solution, different
  fingerprint. FastCDC's gear hash + normalization is the current
  standard and its per-byte cost is the lowest of the family in
  pure Python.
- **Vectorizing the loop with numpy**: would raise throughput
  substantially but adds a runtime dependency to a lean CLI whose
  current dependencies are all crypto/network/protocol-necessary.
  Rejected for 1.10; revisit if CDC becomes the default.
- **A C extension / Rust helper**: fastest option, rejected on build
  and distribution complexity (wheels per platform) for a feature
  that is opt-in anyway.

## Consequences

**The protocol and peers are untouched.** Chunks are content-addressed
and manifests are exchanged as-is; `collection_fingerprint` (ADR-0032)
fingerprints the layout and works identically for content-defined
layouts. Two peers configured with *different* strategies interoperate
correctly — the delta exchange simply finds fewer shared chunk hashes
and re-sends the difference. A deployment that switches strategies
re-chunks every baseline at its next sync: correct by construction,
but the first transfer after the switch pays a full file again.

**CPU is the price, and it is measured.** The gear loop is honest
pure Python: ~4.6 MB/s uninstrumented on the development machine
versus ~1 GB/s for fixed boundaries — roughly 200× — with the exact
numbers, methodology and the tracemalloc-instrumentation caveat in
`benchmarks/bench_cdc.py` and docs/performance.md. Chunking runs once
per local edit (not per transfer, not per peer), so the practical
question is whether ~22 s of CPU for a 100 MiB edit is cheaper than
re-sending ~90% of 100 MiB over the link in question. On a slow or
metered link it is; on a gigabit LAN it is not — which is why the
default is unchanged and the choice is a configuration line.

**What it buys is measured too.** On the benchmark's seeded 8 MiB
file: re-sending after a 1 KiB insertion at the start drops from
100.0% (fixed) to 11.5% (content-defined); after a 64 KiB overwrite
mid-file, from 50.0% to 8.6%. Both tables are deterministic — a
property of the algorithm and the seeded bytes, portable across
machines.

**The realized chunk mean sits above the target.** The normalized
masks bias toward `avg` but the tail under `max` is real: the
benchmark buffer's 7 chunks mean ~1.17 MiB against a 1 MiB target.
Users sizing manifests or chunk caches should plan against the
observed distribution, not the configured number.

## References

- [ADR-0007](0007-chunking-strategy-as-a-pluggable-port.md) — the port
- [ADR-0009](0009-content-addressable-delta-computation.md) — delta
  sync over content hashes
- [ADR-0032](0032-resumable-transfers.md) — manifest fingerprints
- Xia et al., *FastCDC: a Fast and Efficient Content-Defined Chunking
  Approach for Data Deduplication*, USENIX ATC 2016
- `benchmarks/bench_cdc.py` — both measurements
