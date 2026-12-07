# Protocol

The packet header below is implemented in `core/protocol.py`; the v2
secure frame that wraps it lives in
`infrastructure/networking/replay_protection.py` and
`infrastructure/networking/secure_channel.py`. Sections describing
behaviour that is not built yet are marked *deferred*.

One breaking change to know about: protocol version 1 → 2. v1 and v2
peers do not interoperate. A v2 receiver rejects a v1 frame on the
plaintext version byte, before any decryption, with
`UnsupportedVersionError`.

## Design goals

- **Small, fixed-size header** so a receiver can validate and route a
  packet before touching the (potentially large, streamed) payload.
- **Forward compatible** — a peer running a newer protocol version must be
  able to talk to an older one, or fail predictably rather than silently.
- **Payload format decoupled from the header** — the header is a raw,
  hand-packed binary struct (fixed layout, no ambiguity); the payload is
  MessagePack, so new fields can be added to messages without a protocol
  version bump.

## Packet header layout

Fixed 32-byte header, big-endian:

| Field | Type | Size | Description |
|---|---|---|---|
| `magic` | `uint32` | 4 B | Constant `0x53594E43` (`"SYNC"`), rejects non-SecureSync traffic immediately |
| `version` | `uint8` | 1 B | Protocol version. Receivers reject packets with a `version` they don't support, per §4 |
| `packet_type` | `uint8` | 1 B | See §3 |
| `flags` | `uint16` | 2 B | Bitfield: bit 0 = compressed, bit 1 = encrypted, bit 2 = fragment, bits 3–15 reserved |
| `message_id` | `uint64` | 8 B | Unique per session; used to correlate requests/responses and detect replays |
| `payload_length` | `uint32` | 4 B | Length in bytes of the MessagePack payload that follows |
| `timestamp` | `uint64` | 8 B | Sender's Unix timestamp (ms) — replay-window checks, not a trust anchor by itself |
| `crc32` | `uint32` | 4 B | CRC32 over `payload`, integrity check *before* decryption/decompression |

Total: 32 bytes, followed by `payload_length` bytes of (optionally
compressed, optionally encrypted) MessagePack data.

```text
 0        4    5    6         8                        16
 +--------+----+----+---------+------------------------+
 | magic  |ver |type|  flags  |       message_id        |
 +--------+----+----+---------+------------------------+
 16                 20                    28            32
 +-------------------+---------------------+-----------+
 |  payload_length    |      timestamp      |   crc32   |
 +-------------------+---------------------+-----------+
 |                  payload (payload_length bytes)      |
 +--------------------------------------------------------+
```

## Packet types

| Value | Name | Purpose |
|---|---|---|
| `0x01` | `HELLO` | Protocol/version announcement, first packet of a session |
| `0x02` | `KEY_EXCHANGE` | X25519 public key exchange (see `docs/security.md`) |
| `0x03` | `AUTH` | Peer/device authentication, fingerprint verification |
| `0x10` | `FILE_MANIFEST` | Announces a file and its chunk list |
| `0x11` | `CHUNK_REQUEST` | Requests one or more chunks by hash |
| `0x12` | `CHUNK_DATA` | Chunk payload (streamed, may be fragmented — see flag bit 2) |
| `0x13` | `FILE_DELETE` | Delete notification with the sender's tombstone vector; the receiver decides (ADR-0028) |
| `0x20` | `HEARTBEAT` | Keep-alive / liveness check |
| `0x21` | `PEER_LIST` | Gossip of known peers (future: mesh discovery) |
| `0xF0` | `ERROR` | Structured error response |
| `0xFF` | `CLOSE` | Graceful session termination |

## Versioning strategy

- The header's `version` field is a single monotonically increasing
  integer, not semver — the header layout itself only changes on a major,
  deliberately-announced protocol revision.
- Within one header version, **new payload fields are always additive** —
  MessagePack payloads are maps, so a newer sender can add optional keys
  that an older receiver simply ignores.
- A receiver that gets a packet with a higher `version` than it supports
  responds with `ERROR` (`unsupported_version`) rather than attempting to
  parse it — never guess.
- **Version 2** (Step 1d) wraps every packet in the secure frame of §6.1 and
  is a breaking change: a v1 peer's envelope has no version byte in that
  position, so v2 rejects it with `UnsupportedVersionError` before decrypting.

## Handshake sequence

### Implemented (v2)

The handshake is a single length-prefixed MessagePack request/response over the
handshake port, not a sequence of `Packet` frames:

1. **Initiator → Responder**: `device_id`, `transfer_port`, `manifest_port`,
   `salt`, ephemeral X25519 `public_key`, long-term Ed25519
   `identity_public_key`, and `signature` over `salt ‖ public_key`.
2. **Responder** verifies the signature, pins the identity key
   (trust-on-first-use), then replies with the same fields plus its own
   ephemeral key, signed over `salt ‖ responder_public_key`.
3. Both sides derive `session_id`, `i2r_key` and `r2i_key` (§6.4).

The initiator's session is confirmed as soon as the signed reply verifies. The
responder's session is confirmed by the first successfully authenticated inbound
frame, which proves the peer actually holds the derived keys.

```mermaid
sequenceDiagram
    participant A as Peer A (initiator)
    participant B as Peer B (responder)

    A->>B: hello {device_id, ports, salt, eph_pub, id_pub, sig}
    Note over B: verify sig, pin identity, X25519, HKDF
    B->>A: reply {device_id, ports, eph_pub, id_pub, sig}
    Note over A,B: both derive session_id + i2r/r2i keys
    A->>B: v2 frames (i2r, counter 1..)
    B->>A: v2 frames (r2i, counter 1..)
```

### Target (deferred)

The multi-step `HELLO` / `KEY_EXCHANGE` / `AUTH` exchange below is the long-term
target and is **not** what the code does today. It is part of the item 1e
handshake redesign.

```mermaid
sequenceDiagram
    participant A as Peer A (initiator)
    participant B as Peer B (responder)

    A->>B: HELLO (protocol_version, device_id)
    B->>A: HELLO (protocol_version, device_id)
    Note over A,B: Both sides now know the negotiated protocol version

    A->>B: KEY_EXCHANGE (X25519 public key)
    B->>A: KEY_EXCHANGE (X25519 public key)
    Note over A,B: Both derive the same shared secret (ECDH),<br/>then derive session keys via HKDF

    A->>B: AUTH (device fingerprint, signed challenge)
    B->>A: AUTH (device fingerprint, signed challenge)
    Note over A,B: Peer is only added to the trusted peer store<br/>after explicit user authorization (see security.md)

    A->>B: FILE_MANIFEST (encrypted, AEAD)
    B->>A: CHUNK_REQUEST (which chunks are missing)
    A->>B: CHUNK_DATA (streamed, encrypted, fragment flag as needed)
    Note over A,B: All packets from this point authenticated + encrypted<br/>under the negotiated session key
```

## Integrity and replay protection at the protocol layer

### The v2 secure frame

Every message is a 4-byte length prefix followed by this frame:

```text
[version:1][direction:1][packet_type:1][session_id:8][nonce:12][ciphertext:n][tag:16]
```

`version`, `direction`, `packet_type`, `session_id` and `nonce` are plaintext.
`ciphertext` is the AEAD encryption of the full `Packet.encode()` — the 32-byte
header *including* `message_id` and `timestamp`, plus the payload.

There are **no frame magic bytes**: the version byte is the first thing on the
wire, which is what makes the v1 → v2 break detectable before decryption.

### Associated data

```text
[version:1][direction:1][packet_type:1][session_id:8]
[sender_id_len:2][sender_id][receiver_id_len:2][receiver_id]
```

`sender_id` is taken from the **authenticated session** (`session.peer_id`),
never from a field inside the packet, so a sender cannot claim another identity
by editing the payload. `receiver_id` is the local device ID on receive and the
peer ID on send. All variable-length fields are length-prefixed; raw
concatenation would let `("ab","cd")` and `("abc","d")` produce identical AAD.

`packet_type` is plaintext and covered by the AAD; after decryption the inner
header's `packet_type` must equal the outer one.

### Nonce

```text
[direction:1][counter:8 big-endian][0x00 0x00 0x00]
```

The counter equals `header.message_id` and starts at 1; counter 0 is invalid.
Direction is **role-based**:

| Value | Meaning |
|---|---|
| `0x00` | initiator → responder |
| `0x01` | responder → initiator |

The receiver derives the expected direction from its own role and rejects a
frame carrying any other direction **before decrypting**. Because the nonce is
deterministic, the receiver can recompute it from the plaintext direction and
the decrypted `message_id` and reject a mismatch (`NonceMismatchError`).

### Key schedule

HKDF-SHA256, every variable-length field length-prefixed (`lp(x)` = 2-byte
big-endian length ‖ x):

```text
master     = HKDF(shared_secret, salt, lp("securesync-master-v2") ‖ lp(i_pub) ‖ lp(r_pub))
session_id = first 8 bytes of HKDF(shared_secret, salt, lp("securesync-session-id") ‖ lp(i_pub) ‖ lp(r_pub))
i2r_key    = HKDF(master, lp("securesync-initiator-to-responder") ‖ lp(i_id) ‖ lp(r_id) ‖ session_id ‖ lp(i_pub) ‖ lp(r_pub))
r2i_key    = HKDF(master, lp("securesync-responder-to-initiator") ‖ lp(i_id) ‖ lp(r_id) ‖ session_id ‖ lp(i_pub) ‖ lp(r_pub))
```

The initiator sends with `i2r` and receives with `r2i`; the responder does the
reverse. `session_id` is derived identically on both sides and is never
transmitted during the handshake.

### Sessions and counters

Sessions are keyed by `session_id` for O(1) receive lookup — no trial
decryption across candidate sessions. Several sessions may exist concurrently
for one peer, and a new handshake never replaces an existing session, so a
restarted peer can reconnect and a replayed hello cannot evict a healthy
session. A session that is already confirmed is never downgraded or reset by a
re-recorded handshake with the same `session_id`.

Caps: 8 sessions per peer, 4 unconfirmed per peer, 256 globally (configurable).
Unconfirmed sessions are evicted oldest-created-first; confirmed sessions only
as a last resort, least-recently-used first. Idle timeouts are 60 s
(unconfirmed) and 3600 s (confirmed); key lifetime is capped at 24 h.

### Receive order

1. cheap non-mutating pre-filters: version, session lookup, direction,
   `would_accept(counter)`;
2. AEAD decrypt/authenticate;
3. nonce must equal `derive_nonce(direction, header.message_id)`;
4. inner `packet_type` must equal the outer one;
5. timestamp skew (default 300000 ms) — a *secondary* defence;
6. `window.accept(counter)` — the only state mutation, performed last;
7. mark a responder-side session confirmed, update `last_activity`.

Because the window advances only at step 6, a forged frame with a high counter
cannot lock the legitimate sender out.

`crc32` still catches accidental corruption before decryption — it is **not** a
security mechanism. Tamper-resistance comes from the AEAD tag.

### Deferred

The following are not implemented yet and are tracked for item 1e: a
transcript-bound signed handshake, an explicit key-confirmation message, and an
explicit rekey/teardown signal. Untrusting a peer (item 1f) purges every
session for that peer via `SessionStore.remove_by_peer`.

## Payload compression (ADR-0029)

The inner header's `flags` bit 0 (`PACKET_FLAG_COMPRESSED`, defined as
`0x01` in `core/protocol.py`) marks the payload as zlib-compressed msgpack.
This section describes what is implemented today; the header field existed
from the start, the behaviour is new in ADR-0029.

### On the wire

- `Packet.encode` compresses the msgpack payload **before** computing the
  CRC, so the CRC protects the compressed bytes as transmitted; the
  receiver verifies integrity first and inflates only after that check
  passes. Invalid zlib fails as `PayloadDecompressionError`, never as an
  opaque msgpack error.
- Compression is **adaptive per frame**: if zlib does not shrink the
  payload, the flag is cleared and the raw msgpack bytes travel. A frame
  never says "compressed" while carrying raw bytes, and an incompressible
  payload costs no wire bytes — only the CPU of the attempt.
- Decompression is **bounded** at `MAX_DECOMPRESSED_PAYLOAD` (128 MiB,
  matching the wire-message ceiling): a frame that expands past the
  ceiling, fails to terminate within it, or carries trailing bytes after
  the zlib stream is refused. Compression cannot turn the 4-byte length
  prefix into a memory-exhaustion vector.
- The flag lives inside the AEAD boundary (the ciphertext encrypts the
  whole inner header), so an attacker cannot flip it without breaking
  authentication; a tampered frame fails AEAD, never mis-decodes.

### Negotiation

A peer announces "I can decompress" with one optional msgpack key on every
manifest-exchange request and response payload:

```text
"compression": ["zlib"]
```

One ordinary exchange enables both directions (the request tells the
responder, the response tells the requester), and the recorded capability
lives on the shared `PeerSession`, so chunk pushes on the transfer port
compress too. A peer that never announces — a v1.8.0 peer, or one with
`network.compression_enabled: false` — receives the exact pre-0029 wire
format; msgpack receivers ignore unknown keys, so nothing breaks. zlib
runs at level 1 (`ZLIB_COMPRESSION_LEVEL`); the reasoning and the
measurements are in `docs/performance.md` and
`benchmarks/bench_compression.py`.

Deferred in this area: per-frame algorithm selection when peers announce
several algorithms (the announcement is already a list, so this is
additive), and a dedicated `CAPABILITIES` message type if negotiation
ever needs to happen outside the manifest exchange.

## Resumable pushes (ADR-0032)

A chunk push is fire-and-forget, so an interrupted transfer used to
throw away everything the receiver had already assembled. Two optional
msgpack keys on the `CHUNK_DATA` payload — always sent together, and
only by senders that participate — turn a retry into a continuation:

```text
"manifest_fingerprint": "<64-hex sha256 over the file's full layout>"
"push_id":              "<one attempt's identifier>"
```

The fingerprint is deterministic over the *complete* manifest (per
chunk, in index order: index, offset, size, content digest, plus the
total size). It deliberately excludes the local source path and chunk
IDs, which differ between peers manifesting identical bytes. The
receiver uses it to decide whether an arriving push continues a
partial it is already holding (match → resume, duplicates are
acknowledged without being rewritten) or describes a changed file
(mismatch → discard the stale partial and start fresh). The push ID
bounds each attempt, so a retry that re-sends a filtered subset
finalizes on its own declaration.

The manifest exchange rides one more optional pair, from the receiver
side — `partial_fingerprint` and `partial_indices` — describing the
parked progress for the requested file. A sender whose own fingerprint
matches skips those chunk indices entirely; this is what turns
"the receiver kept its bytes" into "the wire carries only the missing
bytes". Peers that never send the chunk keys get today's behaviour
byte-for-byte, and a peer receiving them without understanding them
ignores the keys — no protocol version bump, in either direction.

## Delta layout announcement (ADR-0034)

Content-defined chunking (ADR-0033) cut boundaries that follow the
bytes, which exposed a gap in the delta path: "the peer holds a chunk
with this digest" stopped implying "at the offset this push assigns
it". A push that omits chunks by digest alone, against a receiver that
fills unsent regions from its existing file, used to assemble stale
bytes into the new offsets after any length-changing edit — silently.

The fix rides the same request/response the push already makes. The
request gains two optional keys, sent only by a sender about to push:

```text
"announced_fingerprint": "<64-hex sha256 over the file's full layout>"
"announced_layout":      {"source_path": "<relative path>",
                          "chunk_size": <n>, "total_size": <n>,
                          "chunks": [ ... full per-chunk metadata ... ]}
```

and the response gains one:

```text
"layout_ack": true
```

A receiver that validates the announcement (entry count and byte sizes
bounded like the push receiver's `PushLimits`, a contiguous layout from
offset 0, a SHA-256 digest on every entry, and the declared fingerprint
matching the layout it claims to describe) stores it, keyed by
(relative path, fingerprint), for the push that follows; the response's
`layout_ack` tells the sender that hash-only delta filtering is safe.
Any failure — missing, malformed, oversized, fingerprint-inconsistent —
answers without the key, and the sender falls back to conservative
same-offset filtering, which is correct against every release. The
announcement replaces the sender's local source path with the relative
path, so the wire never carries absolute paths.

On the receiver side the layout drives placement (omitted chunks' bytes
are re-positioned from the receiver's own held content) and a
finalize-time verification: the assembled image commits only when every
declared digest matches the bytes actually placed. Peers that predate
the announcement ignore all three keys; no protocol version bump in
either direction. The reasoning, the compatibility matrix and the
rejected alternatives are in ADR-0034.

## Open questions

- Exact fragment reassembly strategy for `CHUNK_DATA` on very large files.
- Whether `PEER_LIST` gossip is in scope for the first transfer
  milestone or deferred to a later "mesh discovery" stage.


### Empty files and repeated chunks

The number of frames in a push attempt is the number of selected positions,
not the number of distinct hashes: equal bytes at two offsets are two positions.
A changed layout made entirely of held content still sends one real chunk to
start verified reconstruction. Receivers without layout support cannot safely
truncate a seeded copy; senders refuse that operation instead of reporting success.

A committed zero-byte file has an empty manifest. When a receiver accepts that
layout announcement it includes `empty_push: true` alongside `layout_ack` in
the authenticated manifest response. The sender then sends one zero-byte frame
(index and offset zero, SHA-256 of empty content, `total_chunks: 1`). The frame
triggers the ordinary destination, version and tombstone checks and an atomic
empty-image commit. It is not a content chunk in the stored manifest. An old
peer that does not advertise the capability is not asked to truncate an existing
file. A parked partial with no committed manifest is never a pullable empty file.


### Paged chunk responses

A pull sends `paged_chunks: true` in its authenticated `CHUNK_REQUEST`. A
supporting server replies over the same TCP connection with one or more
`CHUNK_DATA` packets. Each packet has its own authenticated frame counter,
`chunk_page` (zero-based, consecutive), `more_chunks` (boolean), and a list
of chunks in manifest order. Only the last page sets `more_chunks: false`.
No matches produce one empty final page. Repeated content at different
indices is retained. The requester verifies each frame's session and type;
a closed connection is not an end-of-stream marker.

Pages target **8 MiB of uncompressed encoded chunk entries** or at most
128 entries. One supported chunk larger than the target travels alone.
The server uses one manifest snapshot, reads only the next page's ranges
and waits for socket backpressure before reading another. Compression is
still negotiated per session and used adaptively per frame. File publication
still requires verification of the reconstructed image; a partial stream is
not a successfully pulled file. Retrying a pull is safe, but this is not a
new pull-resume mechanism.

An old requester receives one legacy response. A new requester accepts that
format as the first and only response from an old server. To pull more chunk
data than fits a single message, both peers must support paging. The handshake,
frame ceiling, maximum supported individual chunk, and single-message limits
on the manifest and request are unchanged.
