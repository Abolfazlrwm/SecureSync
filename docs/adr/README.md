# Architecture Decision Records

Numbered sequentially, never renumbered or deleted (a superseded decision
gets a new ADR that says so and links back, rather than editing history).

| # | Title | Status |
|---|---|---|
| [0001](0001-clean-architecture-with-ports-and-adapters.md) | Clean Architecture with Ports and Adapters | Accepted |
| [0002](0002-asyncio-as-the-async-runtime.md) | `asyncio` as the Async Runtime | Accepted |
| [0003](0003-cryptography-pyca-as-the-crypto-library.md) | `cryptography` (pyca) as the Sole Cryptographic Library | Accepted |
| [0004](0004-binary-header-with-msgpack-payload.md) | Fixed Binary Header + MessagePack Payload | Accepted |
| [0005](0005-sqlite-for-metadata-storage.md) | SQLite for Metadata Storage | Accepted |
| [0006](0006-filesystem-watcher-port-and-watchdog-adapter.md) | Filesystem Watcher Port with a `watchdog` Adapter | Accepted |
| [0007](0007-chunking-strategy-as-a-pluggable-port.md) | Chunking Strategy as a Pluggable Port (Strategy Pattern) | Accepted |
| [0008](0008-synchronous-chunk-engine-core-with-async-boundary.md) | Synchronous Chunk-Engine Core with an Async Use-Case Boundary | Accepted |
| [0009](0009-content-addressable-delta-computation.md) | Content-Addressable Delta Computation, Reusing the Chunk Cache | Accepted |
| [0010](0010-persistent-manifest-storage-is-chunk-repository.md) | Persistent Manifest Storage Is Already `ChunkRepository` / `FileChunkRepository` | Accepted |
| [0011](0011-peer-discovery-with-mdns-and-in-memory-repo.md) | Peer Discovery with mDNS and In-Memory Peer Cache | Accepted |
| [0012](0012-conflict-resolution-with-version-vectors.md) | Conflict Resolution with Version Vectors | Accepted |
| [0013](0013-sqlite-for-metadata-persistence.md) | SQLite for Metadata Persistence | Accepted |
| [0014](0014-synchronization-orchestrator-state-machine.md) | Synchronization Orchestrator State Machine | Accepted |
| [0015](0015-production-runtime-and-configuration.md) | Production Runtime and Configuration | Accepted |
| [0016](0016-in-process-encrypted-transport.md) | Real Use-Case Wiring, an In-Process Encrypted Transport, and the Disclosed Socket-Transport Gap | Accepted |
| [0017](0017-tcp-transfer-transport.md) | A Real TCP Transport — and Why It Still Isn't Wired Into `main.py` | Accepted |
| [0018](0018-key-exchange-handshake.md) | A Real X25519 Key-Exchange Handshake | Accepted |
| [0019](0019-peer-authentication-and-trust-on-first-use.md) | Peer Authentication and Trust-on-First-Use | Accepted |
| [0020](0020-multi-peer-session-keys-and-main-py-wiring.md) | Multi-Peer Session Keys and Full `main.py` Wiring | Accepted |
| [0021](0021-manifest-exchange-protocol.md) | A Real Manifest Exchange Protocol | Accepted |
| [0022](0022-file-synchronization-use-case.md) | File Synchronization — Explicit Push/Pull, Not Automatic Bidirectional | Accepted |
| [0023](0023-automatic-push-on-peer-discovery.md) | Automatic Push on Peer Discovery | Accepted |
| [0024](0024-version-aware-sync-direction.md) | Version-Aware Sync Direction | Accepted |
| [0025](0025-end-to-end-sync-verification.md) | End-to-End Sync Verification | Accepted |
| [0026](0026-push-receiver.md) | Push Receiver | Accepted |
| [0027](0027-handshake-transcript-binding-gap.md) | The Handshake Is Not Transcript-Bound — a Disclosed Gap for Item 1e | Accepted |
| [0028](0028-delete-propagation.md) | Delete Propagation — the Receiver Decides | Accepted |
| [0029](0029-compression-before-encryption.md) | Compression Before Encryption, Negotiated on the Manifest Exchange | Accepted |
| [0030](0030-tombstone-reconciliation.md) | Tombstone Reconciliation — Pruning What Every Holder Acknowledged | Accepted |
| [0031](0031-bandwidth-limiting-at-the-transfer-seam.md) | Bandwidth Limiting at the Transfer Seam | Accepted |
| [0032](0032-resumable-transfers.md) | Resumable Transfers — Retries Continue Instead of Restart | Accepted |
| [0033](0033-content-defined-chunking.md) | Content-Defined Chunking as an Opt-In Strategy | Accepted |
| [0034](0034-delta-layout-announcement.md) | Delta Placement — Layout Announcement and Verification | Accepted |

## Template for new ADRs

```markdown
# ADR NNNN: <Title>

**Status:** Proposed | Accepted | Superseded by ADR-XXXX
**Date:** <YYYY-MM-DD>

## Context
<What forces are at play; what problem needs a decision>

## Decision
<The decision, stated plainly>

## Consequences
<Positive and negative trade-offs accepted>

## Rejected: <alternative>
<Why it wasn't chosen>
```
