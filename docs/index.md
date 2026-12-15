# SecureSync

SecureSync keeps a folder in sync between two machines that can reach
each other on the network. There is no server in the middle. The devices
find each other over mDNS, prove who they are with Ed25519 identity keys,
and move data over an encrypted TCP connection. When a file changes, only
the chunks that changed are sent, not the whole file — and with the
opt-in content-defined chunking, chunk boundaries follow the bytes
instead of fixed offsets, so an edit that shifts a file's layout re-sends
the region around the edit rather than every chunk behind it. The wire itself
compresses when zlib can actually shrink a payload (negotiated per
session, bomb-guarded on the receiving side), an optional token-bucket
cap paces transfers on a shared or metered link, and a push interrupted
by a dropped connection resumes where it stopped instead of restarting.
`securesync status` reports what the device knows: files, chunk
baselines, tombstone acknowledgement ages, storage, and the network
settings that shaped the last transfer. The
[four-push demo](demo.md#four-pushes-one-report) shows which edits
sent one chunk and when a full copy was needed. For an interrupted
transfer, see [retry cost in bytes](performance.md#resumable-transfers-adr-0032).

It is a beta. The core works and is tested hard: 970 tests, 94% line
coverage, and end-to-end tests that sync real files between two
processes over real sockets — one driving the daemon's watcher, one
driving peer discovery — on every push. That said, it is built for
machines on the same network, or already connected by a VPN you run
yourself. There is no NAT traversal and no relay yet, conflicts are
preserved for manual resolution rather than merged, and tombstones of
deleted files are pruned only after every holder has acknowledged the
deletion and the retention window (30 days by default) has passed —
a peer offline longer than that may resurface its stale copy. The
[roadmap](https://github.com/Abolfazlrwm/SecureSync/blob/main/ROADMAP.md)
tracks all of this.

## Getting started

Grab a wheel from the
[releases page](https://github.com/Abolfazlrwm/SecureSync/releases)
(the package is not on PyPI), check it against the shipped
`SHA256SUMS.txt`, and install it. Then run this on each machine:

```
securesync init --storage-dir ~/.securesync   # create an identity and storage
securesync peers                              # who is on the network
securesync sync path/to/file.txt              # push a file to peers now
securesync daemon                             # keep syncing in the background
```

The first time two machines meet, neither trusts the other yet. Each one
pins the other's key on first use, and a short list of safety words lets
you confirm out of band that you are talking to the machine you think you
are. The handshake, pairing two devices step by step, and every key in
`config.yaml` are covered in the
[configuration guide](configuration.md). If `peers` finds nothing, the
[troubleshooting page](troubleshooting.md) lists the usual causes.

## Reading the internals

The protocol and the code are documented in full, which is not always the
case for a project at this stage, so put it to use:

- [Architecture](architecture.md): the layers, what each one is allowed
  to know about the others, and why they are separated that way.
- [Protocol](protocol.md): the wire format. The 32-byte header, the
  MessagePack payloads, and handshake v3.
- [Security](security.md): the threat model, what the crypto protects
  against, and what it does not.
- [Networking](networking.md): mDNS discovery and the TCP transports.
- [Performance](performance.md): recorded benchmarks and how they were
  measured.

The 34 [ADRs](adr/README.md) record the design decisions and their
reasoning, including
[ADR 0033](adr/0033-content-defined-chunking.md), which measures the
honest CPU price of content-defined boundaries next to the bandwidth
they save, and
[ADR 0034](adr/0034-delta-layout-announcement.md), which closes a
data-integrity gap a real two-device run exposed in the delta path —
every committed file is now either provably matching its declared
digests or not committed. Earlier
[ADR 0027](adr/0027-handshake-transcript-binding-gap.md) is where a
suspected handshake replay break turned out to be false on testing, but
the protection was found to be accidental, and was then enforced properly
in the v3 handshake.

## Running it for real

[Deployment](deployment.md) covers Docker, systemd units, and
multi-device setups. Bugs and questions go to the
[issue tracker](https://github.com/Abolfazlrwm/SecureSync/issues);
security problems go to
[SECURITY.md](https://github.com/Abolfazlrwm/SecureSync/blob/main/SECURITY.md)
instead of a public issue.
