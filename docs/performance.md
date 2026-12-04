# Performance

The benchmark scripts live in `benchmarks/` and run with `make benchmark`.
Numbers below were recorded on a single-vCPU VM (Intel Xeon @ 2.80GHz,
Python 3.12.3, Linux). They are machine-specific; treat them as
indicative, not as promises.

## What the design optimizes for

Constant memory first: files are streamed through the chunk engine, so a
10 GB file costs about the same RAM as a 100 MB one. Then non-blocking
I/O for the network and filesystem work. Encryption comes last because
both AEAD ciphers measure far above the link speeds this tool is meant
for, so it is not the bottleneck.

## Tracked metrics

| Metric | Measured by |
|---|---|
| Hashing speed | `benchmarks/bench_hashing.py` |
| Chunking throughput | `benchmarks/bench_chunking.py` |
| Encryption speed | `benchmarks/networking_benchmarks.py` |
| Networking overhead | `benchmarks/networking_benchmarks.py` |
| Compression savings & CPU cost | `benchmarks/bench_compression.py` |
| Retry retransmission after a dropped transfer | `benchmarks/bench_resume.py` |

## Measured results

### Cryptography

| Cipher | Throughput |
|---|---|
| AES-256-GCM | 1262 MiB/s |
| ChaCha20-Poly1305 | 2413 MiB/s |

### Hashing (SHA-256)

| Size | Throughput |
|---|---|
| 100 MB | 386 MB/s |
| 10 GB | 384 MB/s |

### Wire compression (ADR-0029)

The **savings table is deterministic** — the payloads come from seeded
generators, so these ratios reproduce byte-identically on any machine:

| Payload shape | Wire ratio | Saved |
|---|---|---|
| Source-code-like chunk (4 MiB) | 0.17× | 83.0% |
| Log-file chunk (4 MiB) | 0.01× | 99.4% |
| CSV-like chunk (4 MiB) | 0.52× | 48.4% |
| JPEG-like chunk (4 MiB, incompressible) | 1.00× | 0.0% |
| Manifest, 256 entries (1 GiB file) | 0.08× | 92.4% |

The incompressible row is the adaptive rule doing its job: the frame
travels raw with the flag cleared, so bad content costs no wire bytes —
only the CPU of the attempt, measured below on the development machine
(median of 10 runs; your hardware will differ, re-run
`python -m benchmarks.bench_compression` for your numbers):

| Operation (4 MiB source-code chunk) | Throughput |
|---|---|
| encode + compress (zlib level 1) | ~153 MB/s |
| decode + inflate | ~403 MB/s |

At these rates compression does not become the bottleneck before the
network does on anything slower than gigabit LAN carrying compressible
data; level 1 over higher levels is that tradeoff made explicit — see
`core/protocol.py` and the ADR for why.

### Resumable transfers (ADR-0032)

The **retransmission table is deterministic** — the cut points, the
file and the protocol logic decide it, not the machine. A 48 MiB file
(twelve 4 MiB chunks) is pushed, the transport is cut mid-file at each
fraction, and the retry's wire cost is measured through the real
end-to-end path:

| Connection cut after | Retry, no resume (1.8 behaviour) | Retry, resumable | Of the file | Saved |
|---|---|---|---|---|
| 25% | 48 MiB (100%) | 36 MiB | 75% | 25.0% |
| 50% | 48 MiB (100%) | 24 MiB | 50% | 50.0% |
| 75% | 48 MiB (100%) | 12 MiB | 25% | 75.0% |

The no-resume column is flat by construction: without parked progress
every retry starts from zero. The resume column re-sends exactly the
missing fraction — the feature's whole point on a flaky link.

The one cost resume adds to the hot path is persisting the parked
record on every accepted chunk (an atomic tmp-write + rename of a small
JSON file). Measured on the development machine (median of 10 runs; re-run
`python -m benchmarks.bench_resume` for your numbers): ~0.3 ms per
record at a twelve-chunk file's record size — noise next to a 4 MiB
chunk write, and it only runs while a transfer is actually in progress.

### Memory

Peak RSS stays at about 20 MiB while chunking a 100 MB file, which is
what streamed I/O should do.

## Methodology

Every number is the median of 10 runs. Benchmarks run against generated
data of representative sizes, and each infrastructure adapter is measured
on its own, separate from the domain logic, so a number says something
about that adapter rather than the whole pipeline.
