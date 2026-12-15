<div align="center">
<img src="assets/logo.svg" width="120" height="120" alt="SecureSync logo">

# SecureSync

Encrypted peer-to-peer file synchronization, built from scratch in Python.

[![CI](https://github.com/Abolfazlrwm/SecureSync/actions/workflows/ci.yml/badge.svg)](https://github.com/Abolfazlrwm/SecureSync/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Abolfazlrwm/SecureSync/actions/workflows/codeql.yml/badge.svg)](https://github.com/Abolfazlrwm/SecureSync/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/Abolfazlrwm/SecureSync/branch/main/graph/badge.svg)](https://codecov.io/gh/Abolfazlrwm/SecureSync)
[![Release](https://img.shields.io/github/v/release/Abolfazlrwm/SecureSync)](https://github.com/Abolfazlrwm/SecureSync/releases)
[![Docs](https://img.shields.io/badge/docs-securesync--zeta.vercel.app-526CF8)](https://securesync-zeta.vercel.app)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)]()
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Status](https://img.shields.io/badge/status-beta-orange)]()

</div>

The documentation is rendered at
[securesync-zeta.vercel.app](https://securesync-zeta.vercel.app):
architecture, the protocol spec, the security model, and all 34 ADRs.
The [demo page](https://securesync-zeta.vercel.app/demo/) plays a
recorded two-device run — including a switch to content-defined
chunking that turns a top-of-file edit from twelve transferred chunks
into one — and the script behind it ships in
[demo/run-demo.sh](demo/run-demo.sh) if you would rather run it
yourself.

## What happens when a transfer stops?

A retry can reuse chunks the receiver has already stored. In the
[48 MiB experiment](docs/performance.md#resumable-transfers-adr-0032), the retry sent:

| Connection lost after | Without resume | With resume |
| --- | ---: | ---: |
| 25% | 48 MiB | 36 MiB |
| 50% | 48 MiB | 24 MiB |
| 75% | 48 MiB | 12 MiB |

These are **file payloads on the retry**, not elapsed time or total network traffic.
The fixture uses twelve 4 MiB chunks; different cut points and files change the result.
[Read the experiment](benchmarks/bench_resume.py) or [watch the two-device recording](https://securesync-zeta.vercel.app/demo/).

## What is SecureSync?

SecureSync keeps a folder in sync between two devices on the same network
without a central server. Devices find each other through mDNS,
authenticate each other with Ed25519 identity keys, and exchange file data
over an AES-256-GCM encrypted TCP connection. Transfers are delta-based:
only the chunks that actually changed cross the network.

This is a working program, not a sketch. The end-to-end test
([tests/integration/test_end_to_end_sync.py](tests/integration/test_end_to_end_sync.py))
boots two independent instances, syncs a file from one to the other over
real TCP with real crypto, and checks the result byte for byte. It runs in
CI on every push.

## Architecture

The codebase follows Clean Architecture: the domain layer (chunking, delta
calculation, conflict resolution, version vectors) has no knowledge of the
filesystem, the network, or the database. Every adapter (TCP transport,
cipher, mDNS discovery, SQLite storage) sits behind a port defined in the
domain, so any of them can be swapped without touching the core logic.

Full write-up: [docs/architecture.md](docs/architecture.md) or the [rendered version](https://securesync-zeta.vercel.app/architecture/)

```mermaid
flowchart LR
    A[Filesystem Watcher] --> B[Chunk Engine]
    B --> C[Delta Sync]
    C --> D[Transfer Engine]
    D <--> E[Peer Discovery]
    D --> F[End-to-End Encryption]
    C --> G[Conflict Resolution]
    C --> H[(Metadata DB)]
```

## Features

- Filesystem watching wired into the daemon: a file you create, edit,
  rename, or move inside the sync directory is synced to every online
  peer the moment it settles — with debouncing, via watchdog behind a
  domain port, and without re-syncing files that merely arrived from a
  peer
- Streaming chunking with SHA-256 content addressing, so only the chunks
  that changed since the last baseline cross the network
- Optional content-defined chunking (`storage.chunking_strategy:
  "content-defined"`, ADR-0033): boundaries follow the bytes instead of
  absolute offsets, so an insertion near a file's start re-sends the
  region around it — 11.5% of an 8 MiB file instead of 100% — at the
  cost of pure-Python per-byte CPU (~200× slower than fixed, measured
  in benchmarks/bench_cdc.py); fixed-size chunking stays the default
- Peer-negotiated wire compression (zlib, compress-then-encrypt): text
  and structured files travel with far fewer bytes, incompressible data
  costs nothing, decompression is bomb-guarded, and older peers keep the
  exact legacy wire format
- Optional bandwidth limiting (`network.bandwidth_limit_mib_s`): a
  token-bucket cap per direction, so a sync can share a VPN or metered
  link with everything else on it
- Peer discovery over mDNS
- A binary wire protocol (32-byte header, MessagePack payload) over
  asyncio TCP, encrypted with AES-256-GCM or ChaCha20-Poly1305
- An X25519 handshake with transcript binding and per-direction session
  keys; peers pin each other's Ed25519 identity on first use
- Version vectors for conflict detection, with pluggable merge strategies
  (automatic sync preserves both copies on conflict)
- Deletion propagation: a file deleted on one device is removed from
  every online peer, and from peers that come online later; an edit
  newer than the delete always wins
- Tombstone reconciliation: a deletion's metadata is pruned once every
  holder has acknowledged it and the deletion has aged past the
  retention window (30 days by default, configurable or disableable),
  so the store tracks recently deleted paths, not all of them
- SQLite for metadata: files, chunks, version history
- A push receiver that reconstructs incoming files without any manual
  step on the receiving side
- Resumable transfers (ADR-0032): an interrupted push — dropped
  connection, daemon restart, peer reboot — continues where it stopped;
  a retry after a drop at 75% of a 48 MiB file re-sends 12 MiB, not
  48 MiB (measured in benchmarks/bench_resume.py, not asserted)
- A `securesync status` command that reports this device's sync state,
  chunk baselines, tombstone acknowledgement ages, storage usage, and
  the network settings that shaped the last transfer
- A `securesync` CLI (init / config / status / peers / sync / pull / daemon
  / trust) and YAML configuration with graceful shutdown
- 970 tests at 94% line coverage, property-based tests for the decoders
  and the chunk engine, and a security suite covering path traversal,
  replay, and handshake impersonation

## Installation

Requires Python 3.12 or newer.

### From a release

Each [release](https://github.com/Abolfazlrwm/SecureSync/releases)
carries a wheel, an sdist, a CycloneDX SBOM, and a `SHA256SUMS.txt`
checksum file:

```bash
# verify the download, then install
sha256sum -c SHA256SUMS.txt
pip install securesync-<version>-py3-none-any.whl
```

There is also a container image on GHCR:

```bash
docker pull ghcr.io/abolfazlrwm/securesync:latest
```

### From source

```bash
git clone https://github.com/Abolfazlrwm/SecureSync.git
cd SecureSync
pip install -e ".[dev]"
```

## Quick Start

On each device:

```bash
# Create a device identity and a default config
securesync init --storage-dir ~/.securesync

# Show current configuration (secrets redacted)
securesync config

# List known peers and their trust status
securesync peers

# Inspect this device's sync state (files, storage, network settings)
securesync status -c ~/.securesync/config.yaml

# Confirm that the config, private state and chunk cache are outside the shared tree
securesync check-storage -c ~/.securesync/config.yaml

# Start the sync daemon: discovers peers over mDNS, watches the sync
# directory, and syncs files the moment they change or a peer appears
securesync daemon -c ~/.securesync/config.yaml
```

To push a specific file to a peer right now, without waiting for the
daemon's discovery loop (the peer's port is the `network.port` from
its `config.yaml`):

```bash
securesync sync -c ~/.securesync/config.yaml path/to/file.txt --peer 192.168.1.20:22000
```

To pull a file from a peer:

```bash
securesync pull -c ~/.securesync/config.yaml path/to/file.txt --peer 192.168.1.20:22000
```

After replacing a device or rotating keys, reset trust for it:

```bash
securesync trust <peer-device-id>
```

Large pulls use a single connection with bounded encrypted responses when both
peers support paging. The receiver checks the completed file before replacing
the destination; a broken connection leaves the previous copy in place.

## Verify local files without syncing

Run `securesync verify --all -c ~/.securesync/config.yaml` to check every live
path recorded in the local metadata index. To check selected paths instead,
use e.g. `securesync verify reports/quarterly.pdf notes.txt -c ~/.securesync/config.yaml`.
Paths are relative to the shared directory, not the terminal's current directory.

Verification streams the local bytes against the **recorded** chunk boundaries
and SHA-256 digests, so changing the chunking configuration does not invalidate
this check. It does not re-baseline files, connect to peers, or repair anything.
Use `--json` for automation. [Verification results and exit codes](docs/troubleshooting.md#local-integrity-verification)
explain the difference between a changed file and an inconclusive check.

## Configuration

Configuration lives in a YAML file (default: `config.yaml`). The schema and
all options are documented in [docs/configuration.md](docs/configuration.md).
The main sections are `storage` (sync directory, database path, chunk size),
`network` (handshake, transfer, and manifest ports), `device_id`
(auto-generated if omitted), and `log_level`. Working examples are in
[examples/config](examples/config).

## Documentation

- [docs/architecture.md](docs/architecture.md) — the layers, the ports, and why they are split that way
- [docs/protocol.md](docs/protocol.md) — header layout, packet types, handshake v3
- [docs/security.md](docs/security.md) — threat model, crypto choices, known gaps
- [docs/networking.md](docs/networking.md) — discovery, topology, connection lifecycle
- [docs/performance.md](docs/performance.md) — recorded benchmarks and methodology
- [docs/configuration.md](docs/configuration.md) — every config key the loader parses
- [docs/deployment.md](docs/deployment.md) — Docker, docker-compose, systemd
- [docs/troubleshooting.md](docs/troubleshooting.md) — symptoms and fixes
- [docs/development.md](docs/development.md) — local setup, testing conventions
- [docs/adr/](docs/adr/) — architecture decision records
- [CHANGELOG.md](CHANGELOG.md) — what changed in each release

## Benchmarks

Benchmarks for chunking, hashing, encryption, and the handshake live in
[benchmarks/](benchmarks/). Run them with `make benchmark`. Recorded
results and the methodology are described in
[docs/performance.md](docs/performance.md).

## Roadmap

The short version is in [ROADMAP.md](ROADMAP.md): what works today, what is
next, and what is deliberately out of scope.

## Known Limitations

- Deletions propagate to online peers (and to peers that join later),
  and tombstones are pruned once every holder has acknowledged the
  deletion and the retention window (30 days by default) has passed
  (docs/adr/0030-tombstone-reconciliation.md). A peer that stays
  offline longer than that window may resurface its stale copy when it
  returns, and a peer that *edited* the file since before the delete
  reached it keeps its copy — the edit wins
  (docs/adr/0028-delete-propagation.md).
- An edit made within ~10 seconds after a peer-driven write to the
  *same* file is suppressed by the watcher's echo filter and syncs on
  its next event (see docs/configuration.md's `watch_enabled`).
- A `securesync pull` run from a one-shot CLI process on a device
  whose daemon also watches the directory cannot be echoed-suppressed
  (the registry lives in the daemon process); the daemon will treat
  the pulled file as a local edit. Pushes are unaffected.
- Resumable transfers park partial assemblies on the receiving side;
  parked state is bounded by `storage.resume_retention_days` (default
  7, 0 = off) but is plaintext on disk — the bytes are file content
  already received, not secrets beyond what the sync directory itself
  holds (docs/adr/0032-resumable-transfers.md).
- The handshake is a custom SIGMA-style protocol built on audited
  primitives from the `cryptography` library. The primitives are audited;
  the protocol composition is not.
- Automatic sync leaves both copies untouched on a detected version conflict.
  Inspect the `file_conflict_preserved` event and compare both copies before
  explicitly pushing or pulling the version you want. There is no automatic text merge.

## FAQ

**Why not just use Syncthing?**

If you need a production sync tool today, use Syncthing. It is mature,
battle-tested, and does far more than this project. SecureSync is a
smaller tool built to find out how far a from-scratch P2P sync engine
can go.

**Is the cryptography audited?**

No protocol-level audit has been done. All primitives come from the
audited `cryptography` (pyca) library: X25519 for key exchange, Ed25519
for identity, AES-256-GCM / ChaCha20-Poly1305 for AEAD. The handshake
wrapping them is a custom construction and should be treated as such.
Details in [docs/security.md](docs/security.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow and
coding standards.

## Security

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md). The full
cryptographic design and threat model is in
[docs/security.md](docs/security.md).

## License

[MIT](LICENSE)
