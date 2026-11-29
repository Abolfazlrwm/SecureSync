# SecureSync

**Encrypted peer-to-peer file synchronization, built from scratch in Python.**

Sync files between your own devices over an AES-256-GCM encrypted TCP
connection — no central server, no cloud account, no third party seeing
your data. Devices find each other through mDNS, authenticate each other
with Ed25519 identity keys, and transfer only the chunks that actually
changed.

<div class="grid cards" markdown>

- :material-shield-lock-outline:{ .lg .middle } **End-to-end encrypted**

  ---

  X25519 key exchange with transcript binding, AES-256-GCM and
  ChaCha20-Poly1305 AEAD, explicit replay protection on every frame.

- :material-file-sync-outline:{ .lg .middle } **Delta sync, real-time**

  ---

  Streaming, bounded-memory chunking with SHA-256 content addressing:
  only changed chunks ever cross the network, as the filesystem watcher
  sees them.

- :material-lan-connect:{ .lg .middle } **Serverless peer discovery**

  ---

  Peers announce themselves over mDNS and pair with
  trust-on-first-use; a short safety wordlist lets humans confirm the
  channel out of band.

- :material-source-branch:{ .lg .middle } **Version vectors**

  ---

  Conflicts are detected, not overwritten — pluggable merge strategies
  decide push / pull / conflict / no-op from version vectors, not
  timestamps.

- :material-flask-outline:{ .lg .middle } **Proven, not promised**

  ---

  732 tests at 95% line coverage, property-based decoders, a dedicated
  security suite (path traversal, replay, impersonation), and an
  end-to-end test that syncs a file between two real processes.

- :material-package-variant-closed:{ .lg .middle } **One command**

  ---

  A single `securesync` CLI: init, config, peers, sync, pull, trust,
  daemon — with YAML configuration and a live status dashboard.

</div>

## Quick start

```bash
pip install securesync            # once published; otherwise grab the
                                  # wheel from the GitHub Releases page

# On each device:
securesync init --storage-dir ~/.securesync
securesync peers                  # see who is on the network
securesync daemon                 # discover peers, sync automatically
```

The full walkthrough, including pairing two devices and wiring a
`config.yaml`, is in the [configuration guide](configuration.md).

## Where to go next

| Document | What it covers |
|---|---|
| [Architecture](architecture.md) | Layer layout, ports and adapters, technology decisions |
| [Protocol](protocol.md) | Wire format: headers, frames, handshake v3 |
| [Security](security.md) | Threat model, crypto choices, known gaps |
| [Performance](performance.md) | Recorded benchmarks and methodology |
| [Configuration](configuration.md) | Every config key the loader actually parses |
| [Deployment](deployment.md) | Docker, systemd, multi-device setups |
| [Troubleshooting](troubleshooting.md) | Symptoms, causes, fixes |
| [ADRs](adr/README.md) | All 27 architecture decisions and their reasoning |

## Status

SecureSync is a working beta: sync, discovery, encryption, conflict
handling and the push receiver all work over real TCP, and are verified
end to end on every push. The honest list of what is *not* implemented
yet — deployment polish, NAT traversal, mobile targets — lives in
[ROADMAP.md](https://github.com/Abolfazlrwm/SecureSync/blob/main/ROADMAP.md)
and is worth reading before production use.
