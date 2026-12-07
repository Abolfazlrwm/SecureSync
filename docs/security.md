# Security

Security-relevant decisions each get an ADR under `docs/adr/`, and
this page is revised as those land.

## Design principle

> **SecureSync never implements custom cryptographic primitives.**

Every cryptographic operation is a direct call into
[`cryptography`](https://cryptography.io/) (pyca), which wraps
OpenSSL/BoringSSL. SecureSync's own code is only responsible for *composing*
these primitives correctly (key exchange → key derivation → AEAD encryption
→ nonce management) — never for implementing them.

This principle covers **primitives, not protocol composition**. The handshake —
the current v2 hello/reply and the planned v3 SIGMA-style design
([`docs/design/1e-handshake.md`](design/1e-handshake.md)) — is a **custom,
unaudited protocol**. It composes audited primitives, but the composition itself
has not been independently reviewed. TLS 1.3 with pinned self-signed
certificates was considered and rejected for this project; the reasoning is in
the design doc, §8.

## Cryptographic building blocks

| Purpose | Primitive | Notes |
|---|---|---|
| Key exchange | X25519 (ECDH) | Per RFC 7748; forms the shared secret between two peers |
| Key derivation | HKDF-SHA256 | Derives per-session symmetric keys from the ECDH shared secret |
| Symmetric encryption | AES-256-GCM (default), ChaCha20-Poly1305 (alternative) | Both are AEAD ciphers — every encrypted packet is also authenticated |
| Peer authentication | Ed25519 signatures over a challenge | Proves possession of the peer's long-term private key |
| Device fingerprint | SHA-256 of the peer's long-term public key | Human-verifiable short form (like SSH host key fingerprints) for out-of-band pairing |
| Password/passphrase (if used for pairing) | Argon2id | Memory-hard KDF, resists GPU/ASIC brute force |

### Why AES-256-GCM *and* ChaCha20-Poly1305

Both are offered behind the same `AeadCipher` port (Strategy pattern, see
`docs/architecture.md` §4): AES-GCM benefits from hardware acceleration
(AES-NI) on most modern CPUs, while ChaCha20-Poly1305 is faster in software
on platforms without AES-NI (e.g. some ARM devices). The negotiated cipher
is agreed during the `HELLO`/`KEY_EXCHANGE` handshake (see
`docs/protocol.md`).

### Nonce management

AEAD security depends entirely on **never reusing a nonce with the same
key**. The v2 frame uses a deterministic 96-bit nonce:

```text
[direction:1][counter:8 big-endian][0x00 0x00 0x00]
```

The counter is the packet's per-session `message_id`, allocated under a
read-and-increment with no `await` in between, so two concurrent sends cannot
be handed the same value. The direction byte is role-based and also appears in
the AAD, so the two directions never share a nonce space even if their counters
coincide. A receiver recomputes the expected nonce and rejects a mismatch.
Counters start at 1; counter 0 is invalid.

### Session keys and key rotation

- Every peer-to-peer session derives fresh symmetric keys via HKDF from the
  ECDH shared secret — long-term identity keys are never used directly to
  encrypt bulk data.
- Each direction has its own key (`i2r` / `r2i`), so the initiator's send key
  is never also the initiator's receive key.
- A session's keys have an absolute lifetime (24 h by default) and a message
  cap (`2**32` messages, counter `2**63 - 1`). When either is reached the
  sender opens a **new session** with a fresh handshake; the old session stays
  valid until it expires, so an in-flight transfer is not cut off. *Deferred:*
  an in-band rekey signal without a new TCP connection (item 1e).

## Threat model

Format follows a STRIDE-style walkthrough, scoped to what SecureSync's
protocol and peer-authorization model are responsible for.

| Threat | Description | Mitigation |
|---|---|---|
| **Replay attack** | Attacker captures and re-sends a previously valid encrypted packet | Per-session fixed-size (128-bit) sliding window over the AEAD counter; the counter is the frame nonce, so a replayed frame is caught by a pure pre-filter before decryption and again by the atomic `accept()` after authentication. The window advances only after every check passes, so a forged high counter cannot lock the sender out |
| **Reflection** | Attacker replays a frame back at the peer that sent it | Direction is role-based (`0x00` initiator→responder, `0x01` responder→initiator) and is both in the AAD and bound into the nonce; the receiver checks it before decrypting, and the two directions use different keys |
| **Man-in-the-middle (MITM)** | Attacker intercepts the key exchange and impersonates both ends | X25519 exchange is bound to long-term Ed25519 identity keys; the resulting device fingerprint must be verified (out-of-band, on first pairing) before a peer is trusted — a MITM cannot produce a matching fingerprint without the real peer's private key |
| **Packet injection** | Attacker sends crafted packets into an established session | AEAD authentication tag fails for any packet not encrypted under the correct session key; the AAD binds the version, direction, packet type, `session_id` and both device IDs, so a frame cannot be redirected into another session |
| **Tampering** | Attacker modifies a packet in transit | Same AEAD guarantee as above — GCM/Poly1305 tags cover the entire ciphertext; the plaintext frame header is authenticated through the AAD, so editing `direction`, `packet_type` or `session_id` breaks verification |
| **Spoofing** | Attacker claims to be a device it isn't | Peer authentication step (Ed25519 signature over a fresh challenge, bound to the handshake salt) required before any file data is exchanged |
| **Denial of service (DoS)** | Attacker floods a peer with connection attempts or oversized packets | `payload_length` is validated against a maximum before allocating a receive buffer; per-message read timeouts; a cap on concurrent inbound connections; a bounded inbound queue; and a **per-source-IP handshake rate limit applied before any X25519/Ed25519 work** |
| **Decompression bomb (ADR-0029)** | A peer sends a small compressed frame that inflates to gigabytes | Decompression is streamed with a hard ceiling (`MAX_DECOMPRESSED_PAYLOAD`, 128 MiB): anything that expands past the ceiling, fails to terminate within it, or carries trailing bytes is refused as `PayloadDecompressionError` before msgpack ever sees the bytes |
| **Session-state exhaustion** | Attacker replays hellos to evict healthy sessions | Sessions are capped per peer (8) and per unconfirmed session (4), unconfirmed sessions are evicted oldest-created-first, and a replayed hello cannot downgrade or reset an already-confirmed session |
| **Unauthorized peers** | A technically-valid device tries to sync without the user's consent | New device fingerprints require **explicit user authorization** (CLI prompt / config entry) before any manifest or chunk data is exchanged — trust is opt-in, never automatic |

### What the wire reveals

`version`, `direction`, `packet_type` and `session_id` are **plaintext
metadata**: they are authenticated by the AEAD tag (through the AAD) but not
confidential. A passive observer learns which session and packet type a frame
belongs to and can count frames per session. File names, paths and contents
remain inside the encrypted payload.

**Compression (ADR-0029) adds one observable: frame length now also reflects
how well the payload compresses.** This is the standard compress-then-encrypt
tradeoff — the same one TLS with `Content-Encoding` and every compressed VPN
tunnel make — and its exploitation (CRIME-style probing) needs an attacker who
both influences the compressed plaintext and observes lengths, which here
means a *trusted, authenticated* peer (the handshake and TOFU already gate
everything else). The countermeasure is built in: `network.compression_enabled:
false` sends the exact pre-compression wire format in both directions. Frame
lengths never made confidentiality promises — chunk-sized frames already
bound file sizes from outside — but deployments where even compressibility
must not leak should disable compression.

### Deferred to item 1e

A transcript-bound signed handshake, an explicit key-confirmation message and an
explicit rekey/teardown signal are **not implemented yet**. The handshake signs
the salt and the sender's ephemeral public key, not the full transcript.

Concretely, and as disclosed in
[ADR-0027](adr/0027-handshake-transcript-binding-gap.md):

- **`device_id`, `transfer_port` and `manifest_port` are outside the signed
  bytes.** A captured hello can be relabelled, which pollutes the trust store
  (the real peer's identity key gets pinned under an attacker-chosen device ID)
  and lets the responder store attacker-chosen ports for that peer. The
  identity key itself is bound implicitly, so this is not impersonation of the
  peer — but it is not nothing.
- **The responder has no explicit freshness check.** A replayed hello is
  answered with a fresh ephemeral, so it produces a *different* `session_id`
  and cannot resurrect the captured session — but that is a side effect of the
  key schedule, not an enforced property. Replayed hellos still burn session
  slots; the per-source-IP handshake rate limit and the per-peer unconfirmed
  cap bound the damage.
- **No key confirmation**, so a responder commits a session it never learns is
  usable.

`tests/security/test_handshake_replay.py` encodes all three, with the two
malleability probes as strict expected failures until 1e lands.

### Peer-supplied layout announcements (ADR-0034)

A peer about to push a file announces the chunk layout it will use, over
the manifest exchange. Like everything else peer-supplied, the
announcement is hostile until proven otherwise, and the receiver treats
it accordingly:

- **Bounds mirror the push path.** Entry count is capped at the push
  receiver's `max_total_chunks` (100,000), per-entry size at
  `max_chunk_size`, the whole layout at `max_file_size`, and entries
  must tile the file contiguously from offset 0 with ascending indices.
- **The fingerprint must describe the layout.** A declared
  `announced_fingerprint` that doesn't match `collection_fingerprint` of
  the announced collection is refused — the binding the arriving push's
  chunks will be checked against is not attacker-chosen.
- **Digests are mandatory.** Every entry carries a SHA-256 digest; the
  verification pass at finalize hashes the assembled image against the
  declared digests, so a layout that doesn't describe the sender's
  actual bytes produces a refused commit, never a wrong file.
- **Every failure degrades, never breaks.** A refused announcement is
  answered without the `layout_ack` key, and the requesting peer falls
  back to conservative same-offset filtering; an unexpected error during
  validation or storage is logged and answered the same way. A hostile
  announcement can cost a peer bandwidth (the fallback re-sends), never
  correctness or availability of the exchange.
- **The store is bounded.** Announcements live in a capped, expiring
  in-memory map (128 entries, 60-second retention, oldest-first
  eviction) swept on the same cadence as partial transfers; announcement
  spam cannot accumulate.

## Explicitly out of scope (for now)

- Protection against a fully compromised endpoint (malware with local
  filesystem access can always read plaintext files — no sync tool can
  prevent this).
- Formal, third-party cryptographic audit — a prerequisite before any
  "production-ready" claim; not yet scheduled.
- Anonymity / traffic analysis resistance (SecureSync hides file *contents*,
  not the fact that two IPs are syncing with each other).

## Key storage

Long-term identity keys are stored as raw bytes under the storage
directory (`identity.private` / `identity.public`), with the private
key file created owner-only on POSIX. On Windows, protect the storage
directory with an ACL limited to the device account. Startup refuses a
partial or mismatched pair instead of silently replacing its identity;
restore both matching files from a protected backup before restarting. They are **not** encrypted
at rest today; passphrase-protected key files (Argon2id-derived) are a
planned hardening step and will be documented here when they land.
