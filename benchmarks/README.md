# Benchmarks

This directory holds SecureSync's benchmark suite. See
[`docs/performance.md`](../docs/performance.md) for the full methodology —
what's measured, how, and why.

**Status:** populated. `bench_hashing.py` and `bench_chunking.py` cover
the chunk engine; `bench_cdc.py` measures ADR-0033's content-defined
chunking — the deterministic, machine-independent edit-savings table
(what a shifted edit re-sends, fixed versus content-defined) and the
per-byte CPU cost of the gear-hash loop, with an uninstrumented
throughput row alongside the suite's standard memory-profiled one;
`bench_handshake.py` and `networking_benchmarks.py`
cover the handshake and transfer paths; `bench_compression.py` measures
ADR-0029's wire savings (deterministic, machine-independent) and its CPU
cost; `bench_resume.py` measures what a retry after a mid-file
connection drop actually re-sends, with and without ADR-0032's resume
(deterministic), plus the per-chunk cost of parking progress. A few committed result files (`results_*.txt`) are kept for
reference; they are snapshots from one machine and should not be read as
guarantees.

## Running

```bash
make benchmark
# or directly:
python -m benchmarks
```

Results are written to `benchmarks/results/` (gitignored — these are local,
machine-specific numbers, not committed).

## Adding a new benchmark

1. Add `bench_<module>.py` following the existing naming pattern.
2. Report median of at least 10 runs plus p95 — see
   `docs/performance.md` §3 for the required methodology.
3. Register it in `__main__.py` so `make benchmark` picks it up.
