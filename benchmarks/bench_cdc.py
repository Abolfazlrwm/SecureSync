"""Benchmark: content-defined chunking (ADR-0033) — what it costs, what it buys.

Run directly:

    python -m benchmarks.bench_cdc            # smoke set (fast)
    python -m benchmarks.bench_cdc --full     # full size set (thorough)

Or via the whole suite: `python -m benchmarks` (see `benchmarks/__main__.py`).

Two questions, both answered with measurements of the *real* chunking
path (`StreamingChunkReader` over real files on a real filesystem — the
only path the strategy can run through):

1. *What it buys* (portable, deterministic): the re-sent bytes after two
   edit patterns — a 1 KiB header inserted at a file's start, and a
   64 KiB block overwritten mid-file — for fixed-size versus
   content-defined chunking. The re-sent bytes are computed from chunk
   hash overlap between the before and after manifests, so the table is
   a property of the algorithm and the seeded bytes, not of the machine.

2. *What it costs* (hardware-dependent): chunking throughput, median of
   N runs plus p95 via `_common.measure`, for both strategies over the
   same synthetic file. Content-defined chunking pays pure-Python
   per-byte work that fixed-size chunking does not; this table is where
   that price is stated honestly rather than hidden.

The file bytes are seeded and deterministic; the savings table is
portable, the throughput row is not. Every number here is reproducible
on the machine that ran it; none is transcribed from elsewhere.
"""

from __future__ import annotations

import argparse
import hashlib
import tempfile
from pathlib import Path

from benchmarks._common import (
    FULL_RUNS,
    SMOKE_RUNS,
    BenchmarkResult,
    measure,
    print_results,
    save_results,
)
from securesync.infrastructure.chunking.content_defined_chunking import (
    ContentDefinedChunkingStrategy,
)
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)

#: The benchmark file's size — large enough for ~16 CDC chunks at the
#: 1 MiB default target, small enough to keep the smoke run quick.
_FILE_SIZE = 8 * 1024 * 1024

#: Fixed-size chunk size, matching the engine's documented default.
_FIXED_CHUNK_SIZE = 4 * 1024 * 1024

#: CDC target, matching `storage.cdc_avg_chunk_size`'s default.
_CDC_AVG = 1024 * 1024


def _deterministic_buffer(size: int, seed: bytes = b"securesync-bench-cdc") -> bytes:
    """Seeded pseudo-random bytes: chained SHA-256, identical everywhere."""
    out = bytearray()
    state = seed
    while len(out) < size:
        state = hashlib.sha256(state).digest()
        out += state
    return bytes(out[:size])


def _chunk_digests(
    data: bytes, strategy: object, reader: StreamingChunkReader
) -> list[tuple[int, str]]:
    """Cut ``data`` and return (size, sha256) per chunk."""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = Path(f.name)
    try:
        return [
            (chunk.metadata.size, hashlib.sha256(bytes(chunk.data)).hexdigest())
            for chunk in reader.read_chunks(path, strategy)  # type: ignore[arg-type]
        ]
    finally:
        path.unlink(missing_ok=True)


def _resent_bytes(
    before: bytes, after: bytes, strategy: object, reader: StreamingChunkReader
) -> int:
    """Bytes the after-manifest would push that the before-side doesn't hold."""
    old_hashes = {digest for _, digest in _chunk_digests(before, strategy, reader)}
    return sum(
        size for size, digest in _chunk_digests(after, strategy, reader) if digest not in old_hashes
    )


def _measure_plain(label: str, size_bytes: int, fn, *, runs: int) -> str:
    """Time ``fn`` with a bare perf_counter — no tracemalloc instrumentation.

    `_common.measure` profiles memory alongside timing, and its per-
    allocation tracking inflates any Python loop that allocates an
    integer per byte — which is exactly what the gear hash does. The
    `BenchmarkResult` rows below stay consistent with the rest of the
    suite; this extra row reports what the strategy costs when it is
    not being watched, which is the number that matters for planning.

    Returns:
        A one-line formatted summary: median and p95 throughput.
    """
    import statistics
    import time

    durations = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        durations.append(time.perf_counter() - start)
    median = statistics.median(durations)
    p95 = sorted(durations)[max(0, int(round(0.95 * len(durations))) - 1)]
    median_rate = size_bytes / median / (1024 * 1024)
    p95_rate = size_bytes / p95 / (1024 * 1024)
    return (
        f"    {label:<28}{median * 1000:>10.1f} ms{median_rate:>10.1f} MB/s"
        f"   (p95 {p95_rate:.1f} MB/s)"
    )


def savings_table(reader: StreamingChunkReader) -> str:
    """Render the portable edit-savings comparison as an aligned table."""
    original = _deterministic_buffer(_FILE_SIZE)
    header = b"CHANGELOG: " * 93  # 1023 bytes, inserted at the very front
    # 6.5 MiB in: deep enough into the file that the edit lands inside a
    # typical content-defined chunk rather than the layout quirks of the
    # exact middle (which, for this seeded content, sits inside one of
    # the max-capped chunks). Deterministic like everything else here.
    edit_offset = _FILE_SIZE * 13 // 16
    block_overwrite = (
        original[:edit_offset]
        + _deterministic_buffer(64 * 1024, seed=b"overwritten-block")
        + original[edit_offset + 64 * 1024 :]
    )

    scenarios = [
        ("1 KiB inserted at file start", header + original),
        ("64 KiB overwritten at 6.5 MiB", block_overwrite),
    ]

    lines = [
        f"{'Edit scenario':<34}{'Strategy':<18}{'Re-sent':>12}{'of file':>10}",
        "-" * 74,
    ]
    for label, edited in scenarios:
        for name, strategy in (
            ("fixed 4 MiB", FixedSizeChunkingStrategy(chunk_size=_FIXED_CHUNK_SIZE)),
            ("content-defined 1 MiB", ContentDefinedChunkingStrategy(avg_chunk_size=_CDC_AVG)),
        ):
            resent = _resent_bytes(original, edited, strategy, reader)
            lines.append(f"{label:<34}{name:<18}{resent:>10,} B{resent / len(original):>9.1%}")
    return "\n".join(lines)


def run(runs: int) -> list[BenchmarkResult]:
    """Benchmark chunking throughput for both strategies over one file.

    Args:
        runs: How many timed repetitions per strategy.

    Returns:
        One `BenchmarkResult` per strategy.
    """
    reader = StreamingChunkReader()
    results: list[BenchmarkResult] = []
    with tempfile.TemporaryDirectory(prefix="securesync-bench-cdc-") as work_dir:
        target = Path(work_dir) / "cdc_input.bin"
        target.write_bytes(_deterministic_buffer(_FILE_SIZE))
        for name, strategy in (
            ("fixed 4 MiB chunks", FixedSizeChunkingStrategy(chunk_size=_FIXED_CHUNK_SIZE)),
            ("content-defined 1 MiB", ContentDefinedChunkingStrategy(avg_chunk_size=_CDC_AVG)),
        ):
            results.append(
                measure(
                    name,
                    _FILE_SIZE,
                    lambda s=strategy: [_ for _ in reader.read_chunks(target, s)],
                    runs=runs,
                )
            )

        print("Throughput, uninstrumented (no tracemalloc; the per-byte integer")
        print("allocations of a Python gear-hash loop are heavily inflated by")
        print("allocation tracking — this row is the planning number):")
        for name, strategy in (
            ("fixed 4 MiB chunks", FixedSizeChunkingStrategy(chunk_size=_FIXED_CHUNK_SIZE)),
            ("content-defined 1 MiB", ContentDefinedChunkingStrategy(avg_chunk_size=_CDC_AVG)),
        ):
            print(
                _measure_plain(
                    name,
                    _FILE_SIZE,
                    lambda s=strategy: [_ for _ in reader.read_chunks(target, s)],
                    runs=runs,
                )
            )
    return results


def main(argv: list[str] | None = None) -> None:
    """CLI entry point: report savings, then throughput.

    Args:
        argv: Arguments to parse instead of `sys.argv`, so
            `benchmarks/__main__.py` can invoke this programmatically
            when running the whole suite.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run more repetitions (thorough) instead of the smoke set.",
    )
    args = parser.parse_args(argv)
    runs = FULL_RUNS if args.full else SMOKE_RUNS

    print("Edit-savings (deterministic, portable — a property of the algorithm):")
    print(savings_table(StreamingChunkReader()))
    print()

    results = run(runs)
    print_results("bench_cdc", results)
    output_path = save_results("bench_cdc", results)
    print(f"\nResults written to {output_path}")


if __name__ == "__main__":
    main()
