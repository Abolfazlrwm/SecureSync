# Configuration

This is the schema `YamlConfigLoader` parses, and the same one the
files in `examples/config/`, `docker-compose.yml`, and the deployment
guide use.

## Configuration sources

Right now two sources exist:

1. `config.yaml` (path passed to `securesync daemon --config`, default
   `config.yaml` in the working directory)
2. Built-in defaults for every omitted key

Command-line flags and `SECURESYNC_*` environment variables are planned
but not implemented yet; the daemon only takes `--config`.

## Check the storage layout before starting

Run `securesync check-storage -c config.yaml` from the daemon's working
directory. It reads the configuration without creating a database, generating keys,
or opening a socket; an invalid layout exits nonzero. This is a layout check,
not a permissions or connectivity probe.

The database directory also holds the device identity and peer pins. Keep
it and the daemon configuration outside the sync tree, and use a separate, non-overlapping chunk cache.
An empty config is not a safe deployment layout. Relative paths are relative
to the process working directory. When the cache path is omitted it defaults
to `chunks` beside the database. Earlier versions ignored an explicit cache
path at runtime: point it at the existing cache to retain baselines when
upgrading. No files are moved automatically.

## Device identity across upgrades

New installations use a stable ID derived from the public signing key. The
daemon and one-shot commands therefore agree even when `device_id` is omitted.
Explicit names, including a legacy literal `auto`, keep their meaning: changing
a name creates a different version-vector participant. Existing installations
that need to retain a previous name should configure it explicitly. Verify
fingerprints out of band when pairing; no trust pins are migrated or removed.
Re-running `init` leaves the existing configuration unchanged.

## Schema (`config.yaml`)

```yaml
# "development", "testing" or "production". Selects the RuntimeProfile;
# only "production" is meaningfully wired today.
profile: "production"

# Omit (or null) for a stable ID derived from the persistent device identity.
device_id: null

storage:
  # Directory this device syncs. Every cross-peer file reference is
  # relative to this root.
  sync_directory: "/home/user/Documents"
  # SQLite metadata database (files, chunks, version history).
  database_path: "/home/user/.securesync/metadata.db"
  # Directory for the JSON chunk manifests (the ChunkRepository cache).
  chunk_repository_path: "/home/user/.securesync/chunks"
  # Chunk size in bytes; must match FixedSizeChunkingStrategy's default
  # unless you have a reason to change it.
  chunk_size: 4194304  # 4 MiB
  # Which chunking strategy decides chunk boundaries (ADR-0033):
  #   "fixed"            - cut every `chunk_size` bytes (default)
  #   "content-defined"  - cut where a rolling fingerprint over the
  #                        actual bytes crosses a threshold, so edits
  #                        that shift the file's layout (an insertion
  #                        near the top) do not invalidate every stored
  #                        chunk. Costs honest pure-Python CPU per byte
  #                        (~200x slower than fixed, measured in
  #                        benchmarks/bench_cdc.py); opt-in for a reason.
  # Switching a deployment between strategies re-chunks every baseline
  # at its next sync — correct (chunks are content-addressed) but the
  # first transfer pays for the whole file again.
  chunking_strategy: "fixed"
  # Target mean chunk length for the content-defined strategy, in
  # bytes; a power of two between 64 KiB and 16 MiB. The strategy
  # derives its minimum (avg/4) and maximum (avg*4) bounds from this.
  # The realized mean lands somewhat above the target — the benchmark
  # buffer's chunks average ~1.17 MiB against the 1 MiB default.
  cdc_avg_chunk_size: 1048576  # 1 MiB
  # Whether the daemon watches sync_directory and syncs a file to every
  # online peer the moment it settles (create/modify/delete/move).
  # Default true. Set false to react only to peer discovery, like
  # releases before 1.8 did. Deletions are recorded as local
  # tombstones either way; deletions propagate to online peers and
  # to peers that come online later (ADR-0028).
  watch_enabled: true
  # Tombstone reconciliation (ADR-0030): how often the daemon runs the
  # pass that prunes tombstones every peer (and this device) has
  # acknowledged, in seconds. Default 3600 (hourly). Set 0 to disable
  # the periodic pass — tombstones are then kept forever, exactly like
  # releases before 1.9.
  tombstone_reconcile_interval_s: 3600
  # Minimum age of the youngest acknowledgement before a
  # fully-acknowledged tombstone may be pruned, in days. Default 30.
  # This is the margin against a peer that has been offline since
  # before the deletion rejoining with a stale copy and re-syncing it
  # (the one correctness tradeoff of pruning at all — see ADR-0030).
  # Set 0 to never prune, whatever the interval.
  tombstone_retention_days: 30
  # Resumable transfers (ADR-0032): how long a parked partial transfer
  # — a push that was interrupted and will resume from what this
  # device already holds — is kept before its temporary file and
  # bookkeeping are discarded, in days. Default 7. Progress survives
  # daemon restarts within this window, and peers re-send only the
  # missing chunks (see docs/performance.md for the measured savings).
  # Set 0 to disable resumable transfers entirely: partial assemblies
  # are discarded on inactivity and shutdown exactly like releases
  # before 1.9, and every retry re-transfers the whole file.
  resume_retention_days: 7

network:
  # Handshake server port: peers connect here to authenticate and
  # negotiate session keys. The transfer and manifest ports are
  # exchanged as part of the signed handshake payload, so they do not
  # need to be adjacent or pre-agreed.
  port: 8080
  transfer_port: 8082
  manifest_port: 8083
  discovery_enabled: true
  mDNS_service_type: "_securesync._tcp.local."
  # Wire compression (ADR-0029): peers negotiate adaptively over the
  # manifest exchange, and compressible payloads (source code, logs,
  # CSVs, manifests) travel with far fewer bytes — measured savings and
  # CPU cost are in docs/performance.md. Default true. Set false to
  # send the exact pre-1.9 wire format: no announcement, no compressed
  # frames in either direction (e.g. on a fast LAN with a slow CPU, or
  # when frame lengths must not correlate with content compressibility,
  # see docs/security.md).
  compression_enabled: true
  # Bandwidth limit (ADR-0031): steady-state cap on chunk transfers, in
  # MiB per second (1024² bytes), applied to each direction
  # independently — a value of 2 means 2 MiB/s of upload AND 2 MiB/s of
  # download. Applies to daemon and one-shot sync/pull. Unsolicited pushes a peer
  # sends are paced by that peer's own limiter. Default 0: no limiter
  # is built at all, and the daemon syncs as fast as the wire allows.
  bandwidth_limit_mib_s: 0.0
# "DEBUG", "INFO", "WARNING", "ERROR"
log_level: "INFO"
```

Unknown keys are rejected by `check-config`. Normal startup ignores unknown
extension keys for compatibility, but rejects invalid values for known settings.

## Environment variable mapping (planned)

Not implemented yet. The plan: variables mirror the YAML path,
uppercased with `_` separators, and a double underscore `__` separates
nesting levels — e.g. `SECURESYNC_NETWORK__TRANSFER_PORT=8084` would
override `network.transfer_port` (a single underscore stays available
inside a key name without ambiguity).

## Validation

Run `securesync check-config -c config.yaml` before deployment. This checks
known values, unknown keys, duplicate YAML settings, and sync/state separation.
It never generates an identity, opens a listener, creates a database, or starts
discovery. It does not probe host permissions or whether another process owns
a port. Use `--json` for `{schema_version, valid, error}`; exit 0 means valid,
exit 2 means invalid. The first error is reported without printing the value.

Use real YAML booleans and numbers, not quoted strings. Ports must be distinct
integers from 1 to 65535; zero is only a disable switch for settings whose
schema says so (bandwidth, retention and reconciliation). Bandwidth must be
finite and nonnegative, retention days and reconciliation seconds whole and
nonnegative. Fixed chunks must fit the receiver's 64 MiB maximum. The CDC mean
must be a power of two in the documented range. Existing configs with the
wrong types should be corrected rather than relying on implicit truthiness or
numeric conversion. YAML merge defaults may still be explicitly overridden.

## Transfer policy details

The limit is per process and per direction, measured in **uncompressed content
bytes**, not total interface traffic. The daemon and the one-shot CLI both pace
initiated pushes and pulls. Pulls reserve tokens before requesting a batch, not
while holding an idle network connection. A hash request selects every matching
position: repeated content is billed in full, requested once, and can arrive in
a short burst after the reservation. Unlimited transfers retain the usual single
request with paged replies. Control traffic, unsolicited inbound pushes and
serving another device's pull are not independently shaped by this setting.

## Hot reload (planned)

Hot reload is not wired up yet; today a config change takes effect
after a restart. The plan is to watch `config.yaml` with the existing
filesystem-watcher infrastructure. Not every setting would be safely
hot-reloadable:

| Reloadable without restart | Requires restart |
|---|---|
| `storage.sync_directory` (add/remove roots) | `network.port` |
| `log_level` | `device_id` |

This table will be enforced in code (an attempt to hot-reload a
restart-only key logs a warning and is ignored, not silently
half-applied).
