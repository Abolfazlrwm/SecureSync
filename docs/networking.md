# Networking

## Discovery mechanisms

SecureSync supports two complementary discovery mechanisms:

| Mechanism | Scope | How it works |
|---|---|---|
| UDP broadcast | Local subnet | Periodic broadcast announcement (device ID + fingerprint + listening port) on a well-known UDP port; peers on the same subnet respond directly |
| mDNS (`_securesync._tcp.local.`) | Local network, works across some VLAN configurations broadcast doesn't | Standard multicast DNS service advertisement, discoverable with generic mDNS tooling for debugging |

Both mechanisms only **announce presence** — no file metadata or sync data
is ever included in a discovery packet. A discovered device becomes a
*candidate* peer; it only becomes a *trusted* peer after the authentication
and authorization steps in `docs/security.md` §3.

## Network topology

```mermaid
flowchart TB
    subgraph LAN["Local Network"]
        DevA["Device A<br/>(SecureSync)"]
        DevB["Device B<br/>(SecureSync)"]
        DevC["Device C<br/>(SecureSync)"]
    end

    DevA <-->|"UDP broadcast<br/>(discovery)"| DevB
    DevA <-->|"UDP broadcast<br/>(discovery)"| DevC
    DevB <-->|"UDP broadcast<br/>(discovery)"| DevC

    DevA <==>|"TCP + TLS<br/>(encrypted sync)"| DevB
    DevB <==>|"TCP + TLS<br/>(encrypted sync)"| DevC

    DevA -.->|"optional: relay for<br/>NAT traversal (future)"| Relay(["Relay server<br/>(not yet in scope)"])
    Relay -.-> DevD["Device D<br/>(remote network)"]
```

SecureSync is fully peer-to-peer for devices on the same broadcast domain.
Cross-network (WAN/NAT-traversed) sync is noted as a future relay-based
extension and is explicitly **out of scope** for now — see
`ROADMAP.md`.

## Peer lifecycle

```mermaid
sequenceDiagram
    participant P as Peer discovery
    participant C as Peer cache
    participant H as Heartbeat monitor
    participant S as Sync session

    P->>C: New candidate discovered (device_id, address)
    C->>C: Deduplicate against known peers
    C->>S: Attempt handshake (see docs/protocol.md)
    alt Handshake + auth succeed AND user has authorized this device
        S->>C: Mark peer as Trusted
        loop Every heartbeat_interval
            H->>S: Send HEARTBEAT
            S-->>H: Response within timeout?
            alt No response
                H->>C: Mark peer Unreachable
                H->>P: Trigger rediscovery
            end
        end
    else Handshake fails or peer unauthorized
        S->>C: Mark peer as Untrusted / Pending
    end
```

## Reconnect strategy

- Missed heartbeats beyond a configurable threshold mark a peer
  `Unreachable` (not removed — its trust state is preserved).
- Reconnection attempts use exponential backoff (base delay, multiplier,
  and cap all configurable — see `docs/configuration.md`) to avoid
  hammering a peer that's briefly offline or a network that's congested.
- A peer that returns via a *new* discovery announcement short-circuits the
  backoff timer and reconnects immediately.

## Connection security

All data-plane connections are TCP wrapped in the application-layer AEAD
scheme described in `docs/security.md`: an X25519 handshake with
Ed25519-signed identity exchange derives per-direction session keys, and
every frame is AES-256-GCM or ChaCha20-Poly1305 sealed with replay
protection. There is deliberately no TLS layer — the handshake binds each
side's Ed25519 identity into the key derivation directly, which is what
together with trust-on-first-use pinning (ADR-0019) makes an impostor peer
undetectable-by-TLS-but-trusted impossible rather than merely unlikely.

## What a running daemon does

A `securesync daemon` instance runs three loops concurrently:

1. **Discovery** (when `network.discovery_enabled` is on): announces this
   device over mDNS and tracks peers that announce themselves. Polling
   picks up newly online peers within ~5 seconds.
2. **Watch** (when `storage.watch_enabled` is on, the default): monitors
   the sync directory with debouncing. A created, modified, renamed, or
   moved file is synced to every currently-online peer through the same
   version-aware direction resolution that discovery pushes use — the
   direction (push/pull/conflict) is decided by version vectors, never
   blind overwrites. Writes the daemon itself caused (a received push or
   pull) are echo-suppressed so they cannot be mistaken for local edits.
3. **Serving**: inbound handshakes, manifest exchanges, and pushed chunks
   are answered continuously, so this device is reachable even when its
   own watcher has nothing to send.

With both flags off, the daemon is a pure receiver: it still serves
explicit `sync --peer`/`pull --peer` pushes but never looks for peers or
files on its own.
