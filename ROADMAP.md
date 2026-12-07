# Roadmap

## What works today

- **Filesystem watching** - recursive monitoring of multiple directories
  (create/modify/delete/rename/move) with debouncing and async dispatch,
  via a `watchdog` adapter behind a domain port, wired into the daemon.
- **Chunk engine** - streaming, bounded-memory chunking (fixed-size by
  default, 4 MiB, configurable) with SHA-256 hashing. The chunking
  strategy is a pluggable port.
- **Content-defined chunking** (ADR-0033) - an opt-in second strategy
  on the same port: boundaries follow the bytes (FastCDC-style gear
  hash, deterministic table), so edits that shift a file's layout re-send
  only the region around the edit — 11.5% of an 8 MiB file after a 1 KiB
  insertion versus 100% for fixed boundaries. The price is honest
  pure-Python per-byte CPU (~4.6 MB/s versus ~1 GB/s, measured in
  `benchmarks/bench_cdc.py`), which is why fixed-size remains the
  default and the choice is one config line.
- **Delta placement** (ADR-0034) - the sender announces the chunk
  layout it is about to push over the manifest exchange, the receiver
  acknowledges it, and only then does delta filtering omit chunks by
  digest alone. Omitted chunks' bytes are re-placed from the receiver's
  own held content at the positions the pushed layout declares, and the
  assembled image is verified hash-for-hash before it may commit — in
  both directions. This is what makes content-defined chunking's byte
  savings survive a length-changing edit, and it upgraded the whole
  sync path: every committed file, pushed or pulled, is either
  provably matching its declared digests or not committed, and pulls
  assemble into a scratch file instead of the live one.
- **Wire compression** (ADR-0029) - negotiated on the manifest exchange,
  applied per frame only when zlib actually shrinks the payload, with
  decompression bounded so a compressed frame cannot inflate past the
  protocol's existing message ceiling. Text-like chunks travel with
  83–99% fewer bytes; the numbers and the CPU cost are measured in
  `benchmarks/bench_compression.py`, not asserted.
- **Bandwidth limiting** (ADR-0031) - an optional token-bucket cap on
  chunk transfers (`network.bandwidth_limit_mib_s`), one bucket per
  direction, wired as a decorator on the transfer port so pushes and
  pulls are paced and the TCP adapter stays byte-plumbing. Idled
  capacity is banked, not wasted; 0 (the default) leaves the hot path
  untouched.
- **Delta sync** - content-hash comparison of a file's current chunks
  against the recorded baseline, so only changed chunks are transferred.
- **Peer discovery** - mDNS via zeroconf, with online/offline tracking.
- **Transfer engine** - a binary wire protocol (32-byte header, MessagePack
  payload) over real asyncio TCP sockets, with replay-protected v2 frames.
- **Encryption** - X25519 key exchange with HKDF-derived per-direction
  session keys, AES-256-GCM and ChaCha20-Poly1305 AEAD ciphers.
- **Peer authentication** - persistent Ed25519 identity per device,
  trust-on-first-use pinning, handshake rate limiting, and a signed
  handshake payload that also exchanges the transfer and manifest ports.
- **Conflict resolution** - version vectors for causal tracking, conflict
  detection, and pluggable merge strategies (preserve both copies by default).
- **Metadata** - SQLite-backed store for files, chunks, and version
  history, plus JSON manifests as the chunk cache.
- **Continuous sync** - the daemon watches its sync directory: a file
  you create, edit, rename, or move is synced to every online peer the
  moment it settles, and a file you delete disappears from every online
  peer too. Peer-driven writes (received pushes, pulls, and applied
  deletions) are echo-suppressed so they cannot corrupt the version
  history.
- **Orchestration** - a sync orchestrator that reacts to discovered peers,
  resolves sync direction per file (PUSH/PULL/CONFLICT/NOOP from version
  vectors), and drives push, pull, and automatic sync.
- **Push receiver** - an unsolicited pushed chunk is decrypted, written at
  the right offset, and the file is finalized once complete, all without
  a manual step on the receiving side.
- **Deletion propagation** (ADR-0028) - deleting a watched file removes
  it from every online peer, and from peers that come online later —
  the tombstone is propagated at discovery time as well. The receiving
  side decides, from its own lineage: an edit newer than (or concurrent
  with) the delete is kept, a lineage-less notification is refused, and
  a directory is never deleted.
- **Tombstone reconciliation** (ADR-0030) - the periodic pass prunes a
  tombstone once every holder has acknowledged holding no copy (the
  peers this device knows about, plus itself) and the youngest
  acknowledgement is older than the retention window (default 30
  days). Storage tracks recently deleted paths, not all of them;
  `storage.tombstone_retention_days: 0` keeps the 1.8 behaviour of
  never pruning.
- **Runtime** - YAML configuration, application bootstrap, structured
  logging, graceful shutdown with signal handling, a CLI, and a Docker
  image.
- **CLI status** - `securesync status [--files]` reads the metadata
  store (read-only SQLite), the chunk cache, and the trust store, and
  reports per-file statistics (chunk baselines, version vectors,
  tombstone state), tombstone acknowledgement ages (ADR-0030), storage
  usage, and the network settings that shaped the last transfer. Live
  per-peer session state stays in the daemon process and is logged
  there, not guessed at from the CLI.
- **Resumable transfers** (ADR-0032) - an interrupted push — dropped
  connection, daemon restart, peer reboot — no longer restarts from
  zero. The sender declares a deterministic manifest fingerprint and a
  per-attempt push id on every chunk; the receiver parks the partial
  assembly (bytes + bookkeeping) in a persisted registry, resumes on a
  fingerprint match (duplicate chunks acknowledged without being
  rewritten), and reports the parked indices back through the manifest
  exchange so the retry carries only the missing chunks. A retry after
  a drop at 75% of a 48 MiB file re-sends 12 MiB instead of 48 MiB
  (measured in `benchmarks/bench_resume.py`, not asserted); a
  finalize-time destination guard refuses to commit over a file that
  changed mid-transfer. `storage.resume_retention_days` (default 7,
  0 = off) bounds parked state; `securesync status` shows it.
- **Verification** - two end-to-end tests over real TCP (one driven by
  peer discovery, one by the filesystem watcher — the latter now also
  proves a deletion propagating to the peer), plus property-based
  tests for the decoders and chunking, and security tests for path
  traversal, replay, and handshake impersonation. 970 tests, 94%
  line coverage.

## Next up

- Nothing pinned. The strongest candidates live in "Out of scope for
  now" below; promoting one is a decision, not a default.

## Out of scope for now

- Merkle tree chunk verification (the chunk port leaves room for it, but
  plain SHA-256 per chunk is sufficient at current scale).
- Making content-defined chunking the default (it shipped opt-in in
  1.10.0; promoting it is a decision about the CPU tradeoff, not a
  feature gap — see ADR-0033).
- CRDT-style merging of concurrent edits to the same file.
- Multi-language client implementations.
- NAT traversal and relaying; SecureSync targets machines that can reach
  each other directly on the network.
