# ADR 0031: Bandwidth Limiting at the Transfer Seam

**Status:** Accepted
**Date:** 2026-12-03

## Context

SecureSync is a background daemon, and its contract with the user is
that it stays out of the way. On a LAN that is easy — the wire is
faster than the chunk engine. But SecureSync explicitly also targets
machines connected through a VPN the user runs themselves
(ROADMAP's "out of scope" note on NAT traversal), and on a VPN or a
metered uplink an unthrottled push of a large directory saturates the
line for everything else sharing it. "Sync at a rate I chose" is the
missing knob between "pause the daemon" and "let it run at line
speed".

Chunk sends arrive in bursts: a 4 MiB chunk every few milliseconds
while a file is being pushed, then silence between files. Any
limiting mechanism has to handle that shape without either wasting
the idle capacity or letting the bursts average out far above the
chosen rate.

## Decision

### 1. A token bucket over bytes, at the port seam

`TokenBucketRateLimiter` (in `shared/`, no I/O, no domain coupling)
implements the classic token bucket: tokens accrue at
`bytes_per_second`, bank up to a burst capacity, and a send spends
tokens proportional to its payload size. A send that outruns the
bucket waits exactly deficit/rate — recomputed from the clock on each
loop iteration, so clock jumps and concurrent spenders cannot desync
the pacing. Clock and sleep are injectable; tests verify the
mathematics against a fake clock with an instant sleep, never against
wall time.

The burst is wired at **two chunk sizes** (`main.py`): a full chunk
can always leave immediately after any idle period — the user chose a
*rate*, not a latency floor, and a sender that has been quiet has
already earned the tokens. The steady state is what the bucket
enforces.

A request larger than the burst can never be satisfied (tokens are
capped), so `acquire` refuses it loudly. Better a wiring error at
startup than a transfer deadlocked mid-flight.

### 2. One decorator on the `TransferTransport` port, two buckets

`RateLimitedTransferTransport` wraps whatever implements the port —
today the TCP transport, tomorrow anything else — with one bucket per
direction, each at the configured limit:

- **Upload**: `send_chunk` acquires the chunk's payload size before
  delegating. This paces pushes (ADR-0023/0024) and the send half of
  pulls.
- **Download**: `request_chunks` acquires each chunk's size as it is
  yielded. This paces the receive half of pulls.
- **Unsolicited pushes** (`receive_pushes`) are deliberately *not*
  paced here: those bytes were already throttled by the sending
  peer's own limiter, and sleeping on a receiver cannot slow a sender
  — it would only buffer delay and grow memory on the receiving side.

The decorator adds no listeners and holds no state of its own; the
shutdown stack keeps the inner transport's `stop`, which the wrapper's
delegates to.

### 3. Zero means absent, not "a limiter that never waits"

`network.bandwidth_limit_mib_s: 0` (the default) skips the wrapper
entirely — no limiter object is constructed and the hot path is
byte-for-byte the unthrottled one. A configured value is MiB per
second (1024² bytes), applied to each direction independently.

## Alternatives considered

**Throttle inside `TcpTransferTransport`**: couples a policy decision
to one adapter, and every future transport (QUIC, in-process) would
re-implement it. The port already defines the unit of work; the
decorator costs nothing to swap between transports. Rejected.

**Sleep a fixed interval per chunk** (e.g. one chunk per second):
simple, but it wastes idle capacity and cannot express a rate in
bytes — a 4 MiB chunk and a 4 KiB chunk would cost the same. Rejected
for the same reason the bucket was chosen over `asyncio.sleep(1/rate)`
loops in every serious traffic shaper.

**Limit at the application layer** (inside `SyncFileUseCase` or the
orchestrator): the orchestrator is the wrong floor — explicit `sync`
pushes, watcher-driven pushes, and pulls all move through the same
transport, and capping at the port covers all of them with one seam.
Rejected as too high up.

**Limit inbound pushes too**: after-the-fact pacing of bytes already
on the wire. Rejected — see the decorator's docstring; it converts
bandwidth into receive-side buffering.

## Consequences

- `network.bandwidth_limit_mib_s` gives deployments on shared or
  metered links a real throttle; the default leaves behaviour
  unchanged and the hot path unwrapped.
- The limiter is off the sync path's correctness: a limiter bug can
  slow a transfer, not corrupt it — chunks still hash-verify on
  arrival (ADR-0027) regardless of pacing.
- Pacing applies per direction independently, so a 1 MiB/s limit
  means 1 MiB/s up *and* 1 MiB/s down, not 1 MiB/s shared.
- What remains deliberately out of scope: per-peer rates (one global
  limit today), priority queues (interactive files jumping ahead of
  bulk sync), and admission control on the receive path.
