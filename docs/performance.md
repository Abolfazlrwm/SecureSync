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

### Memory

Peak RSS stays at about 20 MiB while chunking a 100 MB file, which is
what streamed I/O should do.

## Methodology

Every number is the median of 10 runs. Benchmarks run against generated
data of representative sizes, and each infrastructure adapter is measured
on its own, separate from the domain logic, so a number says something
about that adapter rather than the whole pipeline.
