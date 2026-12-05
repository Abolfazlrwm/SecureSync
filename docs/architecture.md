# Architecture

This page describes the architecture as it exists in the tree today:
peer discovery, encrypted transfers over real TCP sockets, delta
transfers with pluggable chunking, conflict resolution, and the
SQLite metadata store. Each design decision links to the ADR that
records it.

## Architectural Style

SecureSync follows **Clean Architecture** (Hexagonal / Ports & Adapters family).
The dependency rule is: **source code dependencies only point inward.**

```mermaid
flowchart TD
    subgraph Presentation["Presentation Layer"]
        CLI["CLI Entrypoint (main.py)"]
    end

    subgraph Application["Application Layer"]
        UC["Use Cases"]
        ORCH["Sync Orchestrator"]
    end

    subgraph Domain["Domain Layer"]
        ENT["Entities, Value Objects, Ports (interfaces)"]
    end

    subgraph Infrastructure["Infrastructure Layer"]
        FS["Watchdog Watcher"]
        NET["mDNS Discovery / TCP Transport"]
        CRYPTO["Pyca Cryptography"]
        DB["SQLite Metadata Store"]
        CHUNKS["Chunk Engine (fixed + content-defined)"]
        CONFIG["YAML Config Loader"]
    end

    subgraph Core["Core"]
        PROTO["Binary Wire Protocol"]
    end

    subgraph Shared["Shared / Cross-Cutting"]
        ERR["Exceptions, Types"]
    end

    CLI --> UC
    UC --> ENT
    ORCH --> UC
    Infrastructure -.->|implements| ENT
    UC --> Core
    Core --> Shared
    Infrastructure --> Shared
    ORCH --> Infrastructure
```

## Layers

| Layer | Responsibility | Depends on |
|---|---|---|
| `presentation/` | CLI entry point, bootstrap process | `application/`, `infrastructure/` |
| `application/` | Use-case orchestration (e.g., `SyncOrchestrator`, `ResolveConflictUseCase`, `DownloadChunksUseCase`) | `domain/` |
| `domain/` | Entities (`Peer`, `FileMetadata`, `VersionVector`), port interfaces (`MetadataRepository`, `DiscoveryService`, `TransferTransport`, `ChunkingStrategy`, `ChunkRepository`, `FileWatcher`, `IdentityProvider`, `TrustedPeerRepository`, `ConflictRepository`) | nothing (pure Python) |
| `infrastructure/` | Concrete adapters: `WatchdogFileWatcher`, `MdnsDiscoveryService`, `TcpTransferTransport` and `InProcessTransferTransport` (ADR-0017), `FixedSizeChunkingStrategy` and `ContentDefinedChunkingStrategy` (ADR-0033), `FileChunkRepository`, `SqliteMetadataRepository`, `PycaKeyExchangeProvider` and the AEAD ciphers, `YamlConfigLoader`, the handshake/manifest adapters | `domain/`, `shared/` |
| `core/` | Cross-module concerns: `protocol.py` (binary wire protocol) | `shared/` |
| `shared/` | Exceptions, common types | nothing |

## SOLID Principles — how they show up here

- **Single Responsibility**: The `SyncOrchestrator` coordinates components but doesn't implement their logic. Hashing, encryption, and persistence are all in separate modules.
- **Open/Closed**: New merge strategies or transport protocols can be added by implementing new adapters for existing domain ports.
- **Dependency Inversion**: High-level use cases depend on domain ports; low-level infrastructure adapters implement those ports.

## Design Patterns

| Pattern | Where | Why |
|---|---|---|
| Observer | `FileWatcher` → `FileSystemEventObserver` | Multiple consumers react to filesystem events asynchronously. |
| Strategy | `ChunkingStrategy`, `MergeStrategy`, `AeadCipher` | Pluggable algorithms for chunking, conflict resolution, and encryption. Chunking has two implementations today — fixed-size (default) and content-defined (opt-in, ADR-0033) — and a factory (`build_chunking_strategy`) builds either from the same config keys so the daemon and the one-shot CLI cannot drift. |
| Repository | `MetadataRepository` (SQLite), `ChunkRepository` (JSON chunk manifests on disk), `PeerRepository` (In-memory) | Abstracts data persistence and peer caching from the rest of the system. |
| State Machine | `SyncOrchestrator` | Manages the complex lifecycle of the synchronization process (Idle, Syncing, Paused, etc.). |
| Factory | `PycaKeyExchangeProvider`, `build_chunking_strategy` | Encapsulates the creation of cryptographic keys and sessions, and of the chunking strategy from config. |
| Decorator | `RateLimitedTransferTransport` (ADR-0031) | Wraps the transfer port to pace chunk frames with a token bucket; the TCP adapter stays byte-plumbing. |

## Technology Decisions

| Concern | Choice | Why |
|---|---|---|
| Async runtime | `asyncio` | Native Python concurrency for I/O-bound tasks. |
| Filesystem events | `watchdog` | Cross-platform, efficient OS event monitoring. |
| Metadata storage | `sqlite3` (via `aiosqlite`) | Transactional, relational, serverless local database. |
| Cryptography | `cryptography` (pyca) | Industry-standard, audited library for X25519 and AEAD. |
| Wire protocol | Binary + MessagePack | Efficient, compact, and language-agnostic. |
| Configuration | YAML (via `PyYAML`) | Human-readable, structured configuration. |

## Key Domain Concepts

### Version Vectors
We use Version Vectors for causal tracking of file changes. Each device maintains a counter for itself, and these are merged to detect concurrent modifications (conflicts).

### Binary Protocol
A fixed 32-byte header ensures fast packet identification and routing, while the MessagePack payload provides flexible, compact data encoding.

### SQLite Schema
The metadata store uses a relational schema with `files`, `chunks`, and `tombstone_acks` tables (ADR-0030), ensuring referential integrity and efficient querying of large datasets. Chunk bytes are not cached as individual blobs; what persists is each file's chunk manifest — a JSON document in the chunk cache, keyed by a digest of the resolved source path (ADR-0010) — which serves as the baseline the next delta sync diffs against.

## Where the recent design decisions live

The [ADR index](adr/README.md) records every decision; these are the
ones that shape the current transfer path:

- [ADR-0029](adr/0029-compression-before-encryption.md) — wire compression, negotiated per session and applied before encryption.
- [ADR-0031](adr/0031-bandwidth-limiting-at-the-transfer-seam.md) — optional token-bucket bandwidth cap as a transfer-port decorator.
- [ADR-0032](adr/0032-resumable-transfers.md) — resumable pushes via a manifest fingerprint and a persisted partial-transfer registry.
- [ADR-0033](adr/0033-content-defined-chunking.md) — content-defined chunking as an opt-in second strategy on the chunking port.
- [ADR-0034](adr/0034-delta-layout-announcement.md) — the sender announces the chunk layout it is about to push, the receiver acknowledges, and the assembled image is verified hash-for-hash before anything commits.
