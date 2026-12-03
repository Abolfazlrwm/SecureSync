# Roadmap

## What works today

- **Filesystem watching** - recursive monitoring of multiple directories
  (create/modify/delete/rename/move) with debouncing and async dispatch,
  via a `watchdog` adapter behind a domain port, wired into the daemon.
- **Chunk engine** - streaming, bounded-memory chunking (fixed-size by
  default, 4 MiB, configurable) with SHA-256 hashing. The chunking
  strategy is a pluggable port, so content-defined chunking (FastCDC or
  similar) can slot in later without touching callers.
- **Wire compression** (ADR-0029) - negotiated on the manifest exchange,
  applied per frame only when zlib actually shrinks the payload, with
  decompression bounded so a compressed frame cannot inflate past the
  protocol's existing message ceiling. Text-like chunks travel with
  83–99% fewer bytes; the numbers and the CPU cost are measured in
  `benchmarks/bench_compression.py`, not asserted.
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
  detection, and pluggable merge strategies (last-writer-wins today).
- **Metadata** - SQLite-backed store for files, chunks, and version
  history, plus JSON manifests as the chunk cache.
- **Orchestration** - a sync orchestrator that reacts to discovered peers,
  resolves sync direction per file (PUSH/PULL/CONFLICT/NOOP from version
  vectors), and drives push, pull, and automatic sync.
- **Push receiver** - an unsolicited pushed chunk is decrypted, written at
  the right offset, and the file is finalized once complete, all without
  a manual step on the receiving side.
- **Continuous sync** - the daemon watches its sync directory: a file
  you create, edit, rename, or move is synced to every online peer the
  moment it settles, and a file you delete disappears from every online
  peer too — including peers that come online later, and an edit newer
  than the delete always wins (ADR-0028). Peer-driven writes (received
  pushes, pulls, and applied deletions) are echo-suppressed so they
  cannot corrupt the version history.
- **Runtime** - YAML configuration, application bootstrap, structured
  logging, graceful shutdown with signal handling, a CLI, and a Docker
  image.
- **Verification** - two end-to-end tests over real TCP (one driven by
  peer discovery, one by the filesystem watcher — the latter now also
  proves a deletion propagating to the peer), plus property-based
  tests for the decoders and chunking, and security tests for path
  traversal, replay, and handshake impersonation. 828 tests, 95%
  coverage.

## Next up

- Tombstone reconciliation: tombstones persist in the metadata store
  forever; a periodic pass could prune ones every peer has
  acknowledged. Correctness is unaffected; storage is the only cost.
- Resumable transfers for large files and flaky links.
- Bandwidth/rate limiting.
- Per-peer and per-file statistics in the CLI dashboard.

## Out of scope for now

- Merkle tree chunk verification (the chunk port leaves room for it, but
  plain SHA-256 per chunk is sufficient at current scale).
- Content-defined chunking (reserved behind the `ChunkingStrategy` port).
- CRDT-style merging of concurrent edits to the same file.
- Multi-language client implementations.
- NAT traversal and relaying; SecureSync targets machines that can reach
  each other directly on the network.
