"""Benchmark: wire compression (ADR-0029) — savings and CPU cost.

Run directly:

    python -m benchmarks.bench_compression            # smoke set (fast)
    python -m benchmarks.bench_compression --full      # full run count (thorough)

Or via the whole suite: `python -m benchmarks` (see `benchmarks/__main__.py`).

Two questions, both answered with measurements of the *real* code path
(`Packet.encode` with the ADR-0029 flag set), not of zlib in isolation:

1. **Wire savings** — how many bytes does the adaptive compression send
   for the payload shapes a sync session actually carries? The payloads
   are built from seeded generators, so this table is deterministic and
   portable between machines; only the CPU numbers below vary with
   hardware.
2. **CPU cost** — the throughput of compress-then-encode and
   decode-then-inflate on the bulk shape (a 4 MiB source-code-like
   chunk), measured like every benchmark in this suite (median of N runs
   plus p95 via `_common.measure`). Payload construction and the one
   encoding the decode path consumes happen *before* the timed region,
   so the clock only ever sees the compression work itself.

The payload shapes bracket reality: source-code-like text and repetitive
logs compress hard; CSV-like rows moderately; JPEG-like already-compressed
bytes are what the adaptive rule exists for — the frame travels raw and
the only cost is the failed attempt. Every number here is honest and
reproducible on the machine that ran it; none is transcribed from
elsewhere.
"""

from __future__ import annotations

import argparse
import random

import msgpack  # type: ignore[import-untyped]

from benchmarks._common import (
    FULL_RUNS,
    SMOKE_RUNS,
    BenchmarkResult,
    measure,
    print_results,
    save_results,
)
from securesync.core.protocol import (
    PACKET_FLAG_COMPRESSED,
    ZLIB_COMPRESSION_LEVEL,
    Packet,
    PacketType,
    make_header,
)

#: The bulk shape sync moves: one chunk at the chunk engine's default size.
_CHUNK_PAYLOAD_SIZE = 4 * 1024 * 1024
_MANIFEST_ENTRIES = 256  # a 1 GiB file in 4 MiB chunks
#: Fixed seed so the payloads — and therefore the wire-savings table — are
#: byte-identical on every machine and every run.
_SEED = 20261203


def _source_code_like(rng: random.Random, size: int) -> bytes:
    """Synthetic Python-ish source: short lines, repeated tokens, indentation."""
    names = ["handler", "event", "payload", "session", "chunk", "metadata", "offset"]
    verbs = ["return", "await", "self._", "if not ", "for ", "def ", "import "]
    lines = []
    total = 0
    while total < size:
        name_a, name_b, name_c = rng.choice(names), rng.choice(names), rng.choice(names)
        line = f"    {rng.choice(verbs)} {name_a}.{name_b}({name_c})\n"
        lines.append(line)
        total += len(line)
    return ("".join(lines))[:size].encode()


def _log_like(size: int) -> bytes:
    """Highly repetitive log output — the best case for compression."""
    line = b"2026-12-03 12:00:00 INFO  securesync chunk_sent_tcp chunk=OK path=/data/file.bin\n"
    repeats = -(-size // len(line))
    return (line * repeats)[:size]


def _csv_like(rng: random.Random, size: int) -> bytes:
    """Tabular rows: moderately compressible — structured data that still
    benefits, but nowhere near the log file's ratio."""
    rows = []
    total = 0
    while total < size:
        row = (
            f"{rng.randrange(10**9):09d},{rng.randrange(10**6):06d},"
            f"{rng.random():.4f},{rng.choice('abcdefgh')},{rng.randrange(2**16)}\n"
        )
        rows.append(row)
        total += len(row)
    return ("".join(rows))[:size].encode()


def _jpeg_like(rng: random.Random, size: int) -> bytes:
    """Already-compressed bytes: the adaptive rule should send them raw."""
    return rng.randbytes(size)


def _chunk_payload(blob: bytes) -> dict[str, object]:
    """A payload dict shaped exactly like `TcpTransferTransport.send_chunk`'s."""
    return {
        "chunk_id": "c-0001",
        "index": 0,
        "size": len(blob),
        "offset": 0,
        "hash_algorithm": "sha256",
        "hash_digest": "0" * 64,
        "data": blob,
        "relative_path": "data/file.bin",
        "total_chunks": 8,
        "version_counters": {"dev-a": 3},
    }


def _manifest_payload() -> dict[str, object]:
    """A realistic chunk-manifest response for a 1 GiB file in 4 MiB chunks."""
    chunks = [
        {
            "chunk_id": f"c-{i:04d}",
            "index": i,
            "size": _CHUNK_PAYLOAD_SIZE,
            "offset": i * _CHUNK_PAYLOAD_SIZE,
            "hash_algorithm": "sha256",
            "hash_digest": f"{i:064x}",
        }
        for i in range(_MANIFEST_ENTRIES)
    ]
    return {"found": True, "chunks": chunks}


def _payload_shapes(rng: random.Random) -> dict[str, dict[str, object]]:
    """Every payload shape measured, keyed by a human-readable name."""
    size = _CHUNK_PAYLOAD_SIZE
    return {
        "source-code chunk (4 MiB)": _chunk_payload(_source_code_like(rng, size)),
        "log-file chunk (4 MiB)": _chunk_payload(_log_like(size)),
        "csv-like chunk (4 MiB)": _chunk_payload(_csv_like(rng, size)),
        "jpeg-like chunk (4 MiB)": _chunk_payload(_jpeg_like(rng, size)),
        "manifest, 256 entries": _manifest_payload(),
    }


def _wire_bytes(payload: dict[str, object]) -> tuple[int, int]:
    """Return ``(raw_msgpack_len, wire_payload_len)`` for one payload.

    The wire length comes from the real encoder with the compression flag
    set — including its adaptive fallback, so a payload that does not
    shrink reports its raw length honestly.
    """
    raw = len(msgpack.packb(payload))
    encoded = Packet(
        header=make_header(PacketType.CHUNK_DATA, message_id=1, flags=PACKET_FLAG_COMPRESSED),
        payload=payload,  # type: ignore[arg-type]
    ).encode()
    wire = len(encoded) - 32  # header is fixed at 32 bytes
    return raw, wire


def print_wire_savings() -> None:
    """Print the wire-savings table for every payload shape."""
    print("\n=== wire savings per payload shape (seeded, machine-independent) ===")
    print(f"{'payload':<28}{'raw (B)':>12}{'wire (B)':>12}{'ratio':>8}{'saved':>9}")
    for name, payload in _payload_shapes(random.Random(_SEED)).items():
        raw, wire = _wire_bytes(payload)
        ratio = wire / raw
        saved = (1 - ratio) * 100
        print(f"{name:<28}{raw:>12,}{wire:>12,}{ratio:>8.2f}{saved:>8.1f}%")


def run_cpu(runs: int) -> list[BenchmarkResult]:
    """Benchmark CPU cost through the real encode/decode path.

    The payload and the reference encoding are built once, outside the
    timed region, so `measure` times only the compression work a real
    session spends CPU on.
    """
    payload = _payload_shapes(random.Random(_SEED))["source-code chunk (4 MiB)"]
    reference_encoding = Packet(
        header=make_header(PacketType.CHUNK_DATA, message_id=1, flags=PACKET_FLAG_COMPRESSED),
        payload=payload,  # type: ignore[arg-type]
    ).encode()

    def _compress_encode() -> None:
        Packet(
            header=make_header(PacketType.CHUNK_DATA, message_id=1, flags=PACKET_FLAG_COMPRESSED),
            payload=payload,  # type: ignore[arg-type]
        ).encode()

    def _decode_inflate() -> None:
        Packet.decode(reference_encoding)

    return [
        measure("encode+compress", _CHUNK_PAYLOAD_SIZE, _compress_encode, runs=runs),
        measure("decode+inflate", _CHUNK_PAYLOAD_SIZE, _decode_inflate, runs=runs),
    ]


def main(argv: list[str] | None = None) -> None:
    """CLI entry point: wire-savings table + CPU-cost benchmark."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run the full run count (slow) instead of the smoke set.",
    )
    args = parser.parse_args(argv)

    runs = FULL_RUNS if args.full else SMOKE_RUNS

    print_wire_savings()

    results = run_cpu(runs)
    print_results("bench_compression", results)
    output_path = save_results("bench_compression", results)
    print(f"\nResults written to {output_path}")
    print(f"(zlib level: {ZLIB_COMPRESSION_LEVEL} — see protocol.py for why)")


if __name__ == "__main__":
    main()
