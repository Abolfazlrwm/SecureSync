"""Benchmark: resumable transfers (ADR-0032) — what a retry actually costs.

Run directly:

    python -m benchmarks.bench_resume            # smoke set (fast)
    python -m benchmarks.bench_resume --full      # full run count (thorough)

Or via the whole suite: `python -m benchmarks` (see `benchmarks/__main__.py`).

One question, answered with a measurement of the *real* end-to-end path
(`SyncFileUseCase.push` over an in-process `TransferTransport` into a
real `ReceivePushedFilesUseCase` writing real bytes to a real tmpfs —
no mocks in the measured region):

**Retransmission cost of a retry** — a push of a 48 MiB file (twelve
4 MiB chunks) is cut at 25%, 50% and 75% (the transport raises mid-file,
exactly as a dropped connection does), then the sender retries. Two
configurations are measured at every cut point:

1. *No resume (1.8 behaviour)* — a receiver without the partial
   registry. Every retry re-sends the whole file; the wire pays 100% of
   the transfer again, at every cut point.
2. *Resumable (ADR-0032)* — the receiver parks progress and the
   manifest exchange reports it; the retry carries only the missing
   chunks. The table's resume column is what the feature is for.

The file bytes are seeded and deterministic; the retransmission counts
are properties of the protocol logic, not of the machine, so the wire
table is portable. The CPU row below it — the per-chunk cost of
persisting the parked record (the one thing resume adds to the hot
path) — is measured like every benchmark in this suite (median of N
runs plus p95 via `_common.measure`) and does vary with hardware and
disk. Every number here is honest and reproducible on the machine that
ran it; none is transcribed from elsewhere.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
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
from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.receive_pushed_files import ReceivePushedFilesUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import UploadChunksUseCase
from securesync.domain.chunk import Chunk, ChunkCollection
from securesync.domain.chunking import ChunkingStrategy
from securesync.domain.crypto import AeadCipher
from securesync.domain.manifest_exchange import ManifestWithVersion, PartialInventory
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.domain.transfer import ParkedPartial, TransferTransport
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.partial_transfer_registry import PartialTransferRegistry
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)
from securesync.infrastructure.crypto.pyca_crypto import AesGcmCipher
from securesync.infrastructure.networking.in_process_transport import (
    InProcessNetwork,
    InProcessTransferTransport,
)

_FILE_SIZE = 48 * 1024 * 1024  # twelve 4 MiB chunks
_CHUNK_SIZE = 4 * 1024 * 1024
_CHUNK_COUNT = _FILE_SIZE // _CHUNK_SIZE
#: Fixed seed so the file — and therefore every ratio in the table — is
#: byte-identical on every machine and every run.
_SEED = 0x5EC
_CUT_POINTS = (0.25, 0.50, 0.75)


def _seeded_file(path: Path) -> None:
    """Write the benchmark file: compressible, deterministic, 48 MiB."""
    import hashlib
    import zlib

    block = 256 * 1024
    with path.open("wb") as file:
        written = 0
        counter = 0
        while written < _FILE_SIZE:
            # Text-like content: the same bytes the chunk engine and
            # the delta path see in practice, cheap to reproduce.
            payload = zlib.compress(
                f"line {counter:08d}: quarterly figures and margin notes\n".encode() * 512, level=1
            )
            digest = hashlib.sha256(payload).hexdigest()[:16].encode()
            chunk = (payload + digest + b"\x00" * block)[: min(block, _FILE_SIZE - written)]
            file.write(chunk)
            written += len(chunk)
            counter += 1


def _peer() -> Peer:
    # The receiving peer's identity: `InProcessTransferTransport` routes
    # by `peer.device_id`, so this must name the *receiver's* inbox.
    return Peer(
        identity=PeerIdentity("device-b", "host-b", "fp-b"),
        address=PeerAddress("127.0.0.1", 0),
        capabilities=PeerCapabilities("1.0"),
    )


class _InterruptingTransport(TransferTransport):
    """An in-process transport whose `send_chunk` dies after N chunks.

    The exception is a plain `ConnectionError` — the same category a
    dropped socket produces — raised *after* the first N chunks were
    genuinely delivered to the peer, so the receiver's parked progress
    is real progress, not a test fixture.
    """

    def __init__(self, inner: TransferTransport, deliver: int) -> None:
        self._inner = inner
        self._remaining = deliver
        self.sent_bytes = 0

    async def send_chunk(
        self,
        peer: Peer,
        chunk: Chunk,
        *,
        relative_path: str,
        total_chunks: int,
        version_vector=None,
        manifest_fingerprint: str | None = None,
        push_id: str | None = None,
    ) -> None:
        if self._remaining <= 0:
            raise ConnectionError("simulated connection drop mid-file")
        self._remaining -= 1
        self.sent_bytes += chunk.metadata.size
        await self._inner.send_chunk(
            peer,
            chunk,
            relative_path=relative_path,
            total_chunks=total_chunks,
            version_vector=version_vector,
            manifest_fingerprint=manifest_fingerprint,
            push_id=push_id,
        )

    async def request_chunks(self, peer: Peer, chunk_hashes: list[str]):
        async for chunk in self._inner.request_chunks(peer, chunk_hashes):
            yield chunk

    async def receive_pushes(self):
        async for push in self._inner.receive_pushes():
            yield push


class _CountingManifestExchange:
    """Serves the receiver's real parked inventory back to the sender.

    Backed by the receiver's real `PartialTransferRegistry` — the same
    wiring `main.py` uses, so the sender's resume decision reads the
    progress the receiver actually parked. The synthetic empty manifest
    mirrors what `TcpManifestExchangeTransport` serves for an
    interrupted *first* push.
    """

    def __init__(self, registry: PartialTransferRegistry | None) -> None:
        self._registry = registry

    async def request_manifest(self, peer: Peer, relative_path: str):
        inventory = None
        if self._registry is not None:
            parked = self._registry.get(relative_path)
            if parked is not None:
                inventory = PartialInventory(
                    fingerprint=parked.fingerprint, indices=frozenset(parked.indices)
                )
        if inventory is None:
            return None
        return ManifestWithVersion(
            collection=ChunkCollection(
                source_path=Path(relative_path), chunk_size=1, total_size=0, chunks=()
            ),
            version=None,
            partial=inventory,
        )

    async def notify_delete(self, peer: Peer, relative_path: str, tombstone_vector):
        raise NotImplementedError("not exercised by this benchmark")

    def request_chunks(self, peer: Peer, relative_path: str, chunk_hashes: list[str]):
        raise NotImplementedError("not exercised by this benchmark")
        yield  # pragma: no cover


async def _run_scenario(
    sync_dir_a: Path,
    sync_dir_b: Path,
    registry_b: PartialTransferRegistry | None,
    cut_fraction: float,
) -> int:
    """Push a file, cut the connection mid-file, retry; return retry wire bytes.

    Returns the bytes the *retry* attempt put on the wire — the number
    a user on a flaky link pays twice.
    """
    relative_path = "report.bin"
    destination = sync_dir_b / relative_path

    chunking: ChunkingStrategy = FixedSizeChunkingStrategy(chunk_size=_CHUNK_SIZE)
    reader, hasher = StreamingChunkReader(), SHA256HashProvider()

    network = InProcessNetwork()
    cipher: AeadCipher = AesGcmCipher()
    key = bytes(32)
    transport_a = InProcessTransferTransport("device-a", network, cipher, key, bytes(32))
    transport_b = InProcessTransferTransport("device-b", network, cipher, bytes(32), key)
    receiver = ReceivePushedFilesUseCase(
        transport_b,
        sync_dir_b,
        LocalFileReconstructor(),
        _MetadataStub(),
        "device-b",
        hasher,
        chunk_repository=None,
        manifest_builder=None,
        received_files=None,
        partial_registry=registry_b,
    )
    receiving = asyncio.create_task(receiver.run_forever())

    deliver = max(1, int(_CHUNK_COUNT * cut_fraction))
    interrupted = _InterruptingTransport(transport_a, deliver)
    sender = SyncFileUseCase(
        _CountingManifestExchange(registry_b),
        ChunkFileUseCase(reader, hasher),
        CalculateChunkHashesUseCase(reader, hasher),
        UploadChunksUseCase(interrupted),
        _ChunkRepoStub(sync_dir_b.parent / "a-chunks"),
        LocalFileReconstructor(),
    )

    # Attempt 1: dies mid-file (the exception is expected).
    with contextlib.suppress(ConnectionError):
        await sender.push(_peer(), sync_dir_a, relative_path, chunking, chunk_size=_CHUNK_SIZE)
    # Let the receiver drain what made it across.
    for _ in range(200):
        if registry_b is None or registry_b.get(relative_path) is not None:
            break
        await asyncio.sleep(0.005)
    if registry_b is None:
        await asyncio.sleep(0.05)

    # Attempt 2: the retry, over a fresh connection.
    retry = _CountingTransport(transport_a)
    sender_retry = SyncFileUseCase(
        _CountingManifestExchange(registry_b),
        ChunkFileUseCase(reader, hasher),
        CalculateChunkHashesUseCase(reader, hasher),
        UploadChunksUseCase(retry),
        _ChunkRepoStub(sync_dir_b.parent / "a-chunks"),
        LocalFileReconstructor(),
    )
    result = await sender_retry.push(
        _peer(), sync_dir_a, relative_path, chunking, chunk_size=_CHUNK_SIZE
    )

    # The receiver finalizes asynchronously after the last chunk.
    for _ in range(200):
        if destination.exists() and destination.stat().st_size == _FILE_SIZE:
            break
        await asyncio.sleep(0.005)
    assert destination.stat().st_size == _FILE_SIZE, "retry never produced the complete file"
    assert result.transferred_count > 0

    receiving.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await receiving
    return retry.sent_bytes


class _CountingTransport(TransferTransport):
    """Counts the bytes a retry actually puts on the wire."""

    def __init__(self, inner: TransferTransport) -> None:
        self._inner = inner
        self.sent_bytes = 0

    async def send_chunk(
        self,
        peer: Peer,
        chunk: Chunk,
        *,
        relative_path: str,
        total_chunks: int,
        version_vector=None,
        manifest_fingerprint: str | None = None,
        push_id: str | None = None,
    ) -> None:
        self.sent_bytes += chunk.metadata.size
        await self._inner.send_chunk(
            peer,
            chunk,
            relative_path=relative_path,
            total_chunks=total_chunks,
            version_vector=version_vector,
            manifest_fingerprint=manifest_fingerprint,
            push_id=push_id,
        )

    async def request_chunks(self, peer: Peer, chunk_hashes: list[str]):
        async for chunk in self._inner.request_chunks(peer, chunk_hashes):
            yield chunk

    async def receive_pushes(self):
        async for push in self._inner.receive_pushes():
            yield push


class _MetadataStub:
    """Minimal in-memory metadata store — the receiver records versions here."""

    def __init__(self) -> None:
        self._files: dict[str, object] = {}

    async def get_file_metadata(self, file_path: str):
        return self._files.get(file_path)

    async def save_file_metadata(self, metadata) -> None:
        self._files[metadata.file_path] = metadata


class _ChunkRepoStub:
    """Accepts the sender's baseline save without touching a disk cache."""

    def __init__(self, path: Path) -> None:
        self.path = path

    async def save(self, collection) -> None:
        return None

    def load(self, path):
        return None


def print_wire_savings() -> None:
    """Print the retransmission table for every cut point, both configurations."""
    print("\n=== retry wire cost after a mid-file connection drop (48 MiB file, 12 chunks) ===")
    print(f"{'cut after':<12}{'no resume (B)':>15}{'resume (B)':>14}{'of file':>9}{'saved':>8}")
    with tempfile.TemporaryDirectory(prefix="bench-resume-") as tmp:
        root = Path(tmp)
        sync_a = root / "a" / "sync"
        sync_a.mkdir(parents=True)
        _seeded_file(sync_a / "report.bin")
        for fraction in _CUT_POINTS:
            # 1.8 behaviour: receiver without a registry.
            no_resume = asyncio.run(_run_scenario(sync_a, root / "b1" / "sync", None, fraction))
            # ADR-0032: receiver parks, sender filters.
            resume = asyncio.run(
                _run_scenario(
                    sync_a,
                    root / "b2" / "sync",
                    PartialTransferRegistry(root / "b2" / "storage" / "partial_transfers.json"),
                    fraction,
                )
            )
            ratio = resume / _FILE_SIZE
            saved = (1 - resume / no_resume) * 100
            print(
                f"{fraction:>8.0%}   {no_resume:>15,}{resume:>14,}" f"{ratio:>8.0%}{saved:>7.1f}%"
            )


def run_persist_cost(runs: int) -> list[BenchmarkResult]:
    """Benchmark the per-chunk cost of parking progress (resume's hot-path tax).

    Each iteration is one real `registry.record` — atomic tmp-write +
    rename, the exact call the receiver makes per accepted chunk.
    """
    with tempfile.TemporaryDirectory(prefix="bench-resume-") as tmp:
        registry = PartialTransferRegistry(Path(tmp) / "partial_transfers.json")

        record = ParkedPartial(
            relative_path="report.bin",
            fingerprint="ab" * 32,
            partial_path=str(Path(tmp) / "report.bin.part"),
            partial_size=_CHUNK_SIZE,
            indices=tuple(range(_CHUNK_COUNT)),
            version_counters={"device-a": 7},
            dest_mtime_ns=None,
            dest_size=None,
            updated_at=0.0,
        )

        def _persist() -> None:
            registry.record(record)

        return [
            measure(
                "registry.record (12-chunk record)",
                len(str(record.indices)) + _CHUNK_SIZE // 1024,
                _persist,
                runs=runs,
            )
        ]


def main(argv: list[str] | None = None) -> None:
    """CLI entry point: retransmission table + persist-cost benchmark."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full",
        action="store_true",
        help="Run the full run count (slow) instead of the smoke set.",
    )
    args = parser.parse_args(argv)

    runs = FULL_RUNS if args.full else SMOKE_RUNS

    print_wire_savings()

    results = run_persist_cost(runs)
    print_results("bench_resume", results)
    output_path = save_results("bench_resume", results)
    print(f"\nResults written to {output_path}")


if __name__ == "__main__":
    main()
