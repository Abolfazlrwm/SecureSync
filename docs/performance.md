# Performance

The benchmark scripts live in `benchmarks/` and run with `make benchmark`.
The original timing environment was a single-vCPU VM (Intel Xeon @ 2.80GHz,
Python 3.12.3, Linux). Individual experiments below note other environments.
Timings are indicative, not promises.

## Which number answers my question?

- **How many chunks changed?** See [four recorded pushes](demo.md#four-pushes-one-report) of a small report.
- **How many bytes does an edit resend?** Compare [the same edit on an 8 MiB file](#content-defined-chunking-adr-0033). Both the strategy and the target chunk size differ between rows.
- **What does a retry cost?** The [48 MiB interruption test](#resumable-transfers-adr-0032) counts the payload sent **on the retry**, not the initial attempt or elapsed time.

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
| Content-defined chunking savings & CPU cost | `benchmarks/bench_cdc.py` |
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

### Content-defined chunking (ADR-0033)

The **edit-savings table is deterministic** — the file, the edit and
the chunking algorithm decide it, not the machine. An 8 MiB seeded
file is chunked before and after two edit patterns, and the re-sent
bytes are what the after-manifest would push whose chunk hashes the
before-side does not hold:

| Edit scenario | Strategy | Re-sent | Of file |
|---|---|---|---|
| 1 KiB inserted at file start | fixed 4 MiB | 8,389,631 B | 100.0% |
| 1 KiB inserted at file start | content-defined 1 MiB | 962,668 B | 11.5% |
| 64 KiB overwritten at 6.5 MiB | fixed 4 MiB | 4,194,304 B | 50.0% |
| 64 KiB overwritten at 6.5 MiB | content-defined 1 MiB | 721,342 B | 8.6% |

The fixed rows are flat by construction: boundaries sit at absolute
offsets, so an insertion near the top shifts every chunk (the
overwrite re-sends the whole 4 MiB chunk containing it). The
content-defined rows re-send only the chunks overlapping the edit
region — the feature's whole point.

The **CPU price is real and is the reason the strategy is opt-in**.
Measured on the development machine, uninstrumented (median of runs;
`python -m benchmarks.bench_cdc` for your numbers):

| Strategy (8 MiB file) | Median | Throughput |
|---|---|---|
| fixed 4 MiB chunks | ~7 ms | ~1.0–1.2 GB/s |
| content-defined 1 MiB | ~1.8 s | ~4.6 MB/s |

Roughly 200× slower, because the gear hash pays pure-Python per-byte
work where fixed chunking pays none. Chunking runs once per local
edit, not per transfer or per peer, so the trade is "CPU once now"
versus "re-send most of the file over the link". A note on
methodology: the suite's standard `measure()` rows also profile
memory via `tracemalloc`, whose per-allocation tracking inflates a
Python loop that allocates an integer per byte by more than an order
of magnitude (the benchmark prints that row too, clearly labelled) —
the planning number is the uninstrumented one above.

The realized chunk-size distribution lands somewhat above the
configured target: the benchmark buffer's 7 chunks average ~1.17 MiB
against the 1 MiB default, one of them at the 4 MiB hard cap. Plan
manifest and cache sizing against the observed distribution.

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

Read the method next to each result. A median describes repeated timing
measurements; deterministic chunk and payload counts describe one input
and one set of boundaries. An isolated adapter timing does not predict
end-to-end transfer time.


### Large-file pull verification

A Windows loopback run transferred a deterministic 144 MiB file (144 chunks
of 1 MiB) from a daemon to a one-shot pull client with compression disabled.
It used 21 encrypted chunk-data pages; the largest encrypted frame was
7,341,453 bytes. SHA-256 of the installed destination matched the source.
These are file and frame sizes, not peak process memory or a WAN throughput
benchmark. The receiver still needs disk space for reconstruction. The
regression suite separately checks repeated chunks, both compression modes,
a legacy single reply, and a disconnect after the first page followed by retry.
