# ADR 0029: Compression Before Encryption, Negotiated on the Manifest Exchange

**Status:** Accepted
**Date:** 2026-12-03

## Context

SecureSync's wire protocol sends every chunk and manifest as raw msgpack
inside an AEAD frame. For the payload shapes a sync tool actually moves
— source code, logs, CSVs, structured manifests — that leaves a large,
measurable amount of bandwidth on the table: `bench_compression.py`
measures 83–99% savings on text-like 4 MiB chunks and 92% on a
256-entry manifest with zlib level 1, at a throughput that keeps up
with the transfers themselves. "Compression before encryption" has been
on the roadmap since the first release; doing it without breaking the
protocol or opening a new attack surface was the open question.

Four constraints shaped the decision:

1. **No protocol version bump.** The handshake's messages are
   fixed-layout binary with trailing-byte rejection
   (`handshake_messages.py` raises on *any* extra byte), so extending
   them breaks v1.8.0 peers outright, and a `FRAME_VERSION` bump makes
   mixed fleets unable to talk at all. A bandwidth optimization that
   forces every device to upgrade simultaneously is a bad trade.
2. **The receiver must decide from the frame itself.** The transfer port
   is fire-and-forget, one frame per connection, and the two ports'
   connections are independent — any design where a receiver decides
   "is this frame compressed?" from session state can observe the
   session's state change *between* a frame being sent and the same
   frame being read. Session-state-driven decompression has a genuine
   ordering race.
3. **The sender must know before it compresses.** A v1.8.0 receiver's
   `Packet.decode` ignores the `flags` field entirely; if it were handed
   a compressed frame it would feed zlib output to the msgpack decoder
   and the chunk would be dropped as garbage (or worse, on the push
   path, mis-finalized). Compression toward a peer must be gated on that
   peer having said it can handle it.
4. **Compression is an amplification vector.** A length-checked wire
   message becomes dangerous once it expands on arrival: a small frame
   can honestly declare its own size and still inflate to gigabytes. Any
   decompression path needs a hard output ceiling.

## Decision

### 1. Compress inside `Packet`, flagged in the inner header

`PacketHeader.flags` bit 0 (`PACKET_FLAG_COMPRESSED`) marks a payload as
zlib-compressed msgpack. `Packet.encode` compresses *before* computing
the CRC, so the CRC protects the bytes as transmitted and the receiver
verifies integrity, then inflates (a corrupt stream fails as
`PayloadDecompressionError`, never as an opaque msgpack error).
Decompression is bounded: `Packet.decode` inflates through
`decompressobj` and refuses anything that does not terminate within
`MAX_DECOMPRESSED_PAYLOAD` (128 MiB, matching the wire-message ceiling)
or that carries trailing bytes after the stream — a zlib bomb is a
rejected packet, not an allocation.

The compression is **adaptive per frame**: if zlib does not shrink the
payload (random bytes grow slightly), the flag is cleared and the raw
msgpack bytes go out. A frame never claims to be compressed without
carrying compressed bytes, and an incompressible payload costs no wire
bytes at all — only the CPU of the attempt.

The flag lives in the **inner** header, inside the AEAD boundary, so it
is authenticated with the payload it describes. And because the receiver
keys decompression off the frame itself, not off session state, the
cross-connection ordering race in constraint 2 does not exist: a frame
is decompressed exactly when its own header says so, whenever it arrives.

### 2. Negotiation piggybacks on the manifest exchange

The handshake cannot be extended compatibly, and a dedicated capability
message would need every transport to grow connection-lifecycle logic it
does not have. Instead, every manifest-exchange request and response
payload may carry one optional msgpack key:

```text
"compression": ["zlib"]
```

meaning *the sender of this payload can decompress zlib-compressed
frames*. msgpack receivers ignore keys they do not know, so:

- a v1.8.0 peer processes the request normally, answers without the key,
  and the newer side concludes "no announcement, no compression" — the
  exchange itself still succeeds;
- a single exchange (manifest request → response) enables **both**
  directions: the responder records the requester's announcement from
  the request, the requester records the responder's from the response;
- the recorded flag lives on `PeerSession.peer_compression`, which both
  transports share through the same `SessionStore` — so the negotiation
  that happened on the manifest port turns on compression for chunk
  pushes on the transfer port, where the bandwidth actually is.

`SecureChannel.seal` sets `PACKET_FLAG_COMPRESSED` only when the
session's peer announced the capability; `Packet.encode` then makes the
per-frame adaptivity decision. `network.compression_enabled: false` in
config produces byte-for-byte the v1.8.0 wire format in both directions.

### 3. zlib level 1

Level 1 over the default level 6: at 4 MiB chunk sizes, higher levels
start competing with the LAN itself (~30–100 MB/s for level 6 versus
~150 MB/s measured here for the whole encode+compress path at level 1)
while the size difference on real payloads is small. The benchmark is
committed; re-run it before revisiting.

## Consequences

**Positives**

- Wire bytes drop 48–99% on realistic compressible payloads and 92% on
  manifests; incompressible payloads are untouched by the adaptive rule
  (measured: exactly 1.00× on JPEG-like data).
- No protocol break: v1.8.0 peers interoperate with v1.9.0 peers, see
  no behavioural change, and mixed configurations degrade gracefully to
  the legacy wire format per session.
- The decompression ceiling keeps the protocol's memory behaviour
  identical to pre-compression: no frame can make the receiver hold more
  than `MAX_DECOMPRESSED_PAYLOAD` bytes of payload.

**Negatives / accepted tradeoffs**

- **Length leakage grows slightly.** Frame lengths already leak file
  sizes (the transfer port sends one chunk per frame); compression adds
  compressibility as an observable property of frame length. This is the
  standard compress-then-encrypt tradeoff — CRIME-style attacks need an
  attacker who both influences the compressed plaintext and observes
  lengths, which the threat model here bounds to trusted, authenticated
  peers (TOFU, explicit trust). Disclosed in `docs/security.md`; the
  config opt-out exists for deployments where even that matters.
- **CPU is spent attempting compression on frames that end up raw.** The
  adaptive rule cannot know a payload is incompressible without trying;
  level 1 keeps that attempt cheap (~150 MB/s on the reference payload).
- **Compression is progressive, not guaranteed on first bytes.** The
  first frames of a fresh session travel uncompressed until the first
  manifest exchange records the peer's announcement. Correctness is
  never affected; only the first exchange misses the savings.

**Neutral**

- `FILE_DELETE` notifications, chunk requests and manifest requests all
  carry the announcement, so a session used only for deletions
  negotiates too.
- Future algorithms slot into the announced list (`"br"`, `"zstd"`)
  without a format change; a peer supporting several announces all of
  them and each side picks from the intersection. Today there is exactly
  one, and the wire says so.

## Rejected: negotiate in the handshake, or bump the frame version

Both were the obvious first ideas, and both fail the mixed-fleet test:

- **Extending the handshake messages** (`HELLO`/`REPLY` gain a capability
  field) breaks v1.8.0 peers immediately — their decoders reject trailing
  bytes, so a newer initiator can no longer even complete a handshake with
  an older responder. A bandwidth feature that splits a fleet is a
  regression, not an optimization.
- **Bumping `FRAME_VERSION` 2 → 3** with a compression byte in the frame
  would work technically and fails cleanly (old peers reject the version
  byte before decryption), but it makes v1.8.0 and v1.9.0 peers unable to
  talk *at all* — the same fleet-splitting outcome, with the extra cost
  that even sessions that never compress pay the incompatibility.

The piggyback keeps every conversation working: a v1.8.0 peer participates
in negotiations it cannot parse without noticing, and compression only
ever switches on between peers that both asked for it.

## References

- `core/protocol.py` — flag, level, ceiling, adaptive encode, bounded decode
- `infrastructure/networking/compression.py` — announcement builder/parser
- `infrastructure/networking/secure_channel.py` — the seal-side gate
- `infrastructure/networking/tcp_manifest_exchange.py` — where announcements travel
- `benchmarks/bench_compression.py` — every number cited above
