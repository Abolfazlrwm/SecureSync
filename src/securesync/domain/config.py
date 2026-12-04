"""Domain entities for the configuration system."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum, unique


@unique
class RuntimeProfile(StrEnum):
    """Execution profiles for different environments."""

    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    """Network-related configuration."""

    port: int = 8080
    discovery_enabled: bool = True
    mDNS_service_type: str = "_securesync._tcp.local."
    transfer_port: int = 8082
    manifest_port: int = 8083
    # Wire compression (ADR-0029): peer-negotiated, adaptive zlib on the
    # manifest-exchange payloads and, through the shared session state, on
    # chunk pushes. Opt-out rather than opt-in — compressible content is the
    # common case and the negotiation degrades gracefully to the exact v1.8.0
    # wire format against older peers. Set `false` when bandwidth is not the
    # constraint (fast LAN, slow CPU) or when frame lengths must not correlate
    # with content compressibility; see docs/security.md for that tradeoff.
    compression_enabled: bool = True
    # Bandwidth limit (ADR-0031): steady-state cap on chunk transfers, in
    # MiB per second, applied per direction (upload and download each get
    # a bucket of this rate; unsolicited pushes a peer sends are paced by
    # the sender's own limiter). 0 — the default — disables limiting and
    # wires the transport unwrapped: sync as fast as the wire allows.
    bandwidth_limit_mib_s: float = 0.0


@dataclass(frozen=True, slots=True)
class StorageConfig:
    """Storage-related configuration."""

    sync_directory: str
    database_path: str = "metadata.db"
    chunk_repository_path: str = "chunks"
    # Mirrors FixedSizeChunkingStrategy's own default (streaming_chunk_reader.py).
    # Duplicated as a plain literal rather than imported, since domain code
    # must not depend on infrastructure — see ADR-0001.
    chunk_size: int = 4 * 1024 * 1024
    # Which chunking strategy decides chunk boundaries (ADR-0033):
    # "fixed" cuts every `chunk_size` bytes; "content-defined" cuts
    # where a rolling fingerprint over the actual bytes crosses a
    # threshold, so edits that shift the file's layout (an insertion
    # near the top) do not invalidate every stored chunk. "fixed" is
    # the default — content-defined buys delta savings on shifted
    # edits at the cost of honest pure-Python CPU per byte, measured
    # in benchmarks/bench_cdc.py, and switching a deployment between
    # strategies re-chunks every baseline on its next sync (correct
    # by construction — chunks are content-addressed — but the first
    # transfer pays for the whole file again).
    chunking_strategy: str = "fixed"
    # Target mean chunk length for the content-defined strategy, in
    # bytes; a power of two in [64 KiB, 16 MiB]. The strategy derives
    # its minimum (avg/4) and maximum (avg*4) bounds from this. Fixed
    # chunking ignores it.
    cdc_avg_chunk_size: int = 1024 * 1024
    # Whether the daemon watches `sync_directory` and syncs a file the
    # moment it is created or modified. Opt-out, not opt-in: continuous
    # syncing is the daemon's reason to exist (ADR-0006 wired the
    # watcher; ADR-0023 covers the push side). An explicit `false`
    # restores the pre-1.8 behaviour of reacting only to peer discovery.
    watch_enabled: bool = True
    # Tombstone reconciliation (ADR-0030): how often the daemon runs the
    # pass that prunes tombstones every peer has acknowledged, in
    # seconds. 0 disables the periodic pass (pruning off — the 1.8
    # behaviour of keeping every tombstone forever).
    tombstone_reconcile_interval_s: int = 3600
    # Minimum age of the youngest acknowledgement before a
    # fully-acknowledged tombstone may be pruned, in days. The margin
    # against a peer that has been offline since before the deletion
    # rejoining with a stale copy; 0 disables pruning entirely.
    tombstone_retention_days: int = 30
    # Resumable transfers (ADR-0032): how long a parked partial
    # transfer — a push that was interrupted and will resume from what
    # the receiver already holds — is kept before its temporary file
    # and bookkeeping are discarded, in days. 0 disables resumable
    # transfers entirely: partial assemblies are discarded on
    # inactivity and shutdown exactly as before 1.9, and every retry
    # re-transfers the whole file.
    resume_retention_days: int = 7


@dataclass(frozen=True, slots=True)
class Configuration:
    """Root configuration object for the SecureSync application."""

    profile: RuntimeProfile
    storage: StorageConfig
    network: NetworkConfig = field(default_factory=NetworkConfig)
    device_id: str | None = None
    log_level: str = "INFO"
