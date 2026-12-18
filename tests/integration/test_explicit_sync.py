"""End-to-end test of the explicit CLI sync path (`securesync sync --peer`).

The receiving side is a real `bootstrap()`'d daemon (device-b), exactly
as the daemon runs, with discovery off. The sending side is
`sync_paths()` — the exact code `securesync sync` executes, with no
test hooks — pointed at 127.0.0.1. Real handshake with trust-on-first-use
pinning, real manifest exchange, real chunk transfer, and a real delta:
the second push moves one changed chunk, not the whole file.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from securesync.application.orchestration import SyncOrchestrator
from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.domain.chunk import collection_fingerprint
from securesync.domain.transfer import ParkedPartial
from securesync.explicit_sync import ExplicitSyncError, sync_paths
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.partial_transfer_registry import PartialTransferRegistry
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)
from securesync.infrastructure.metadata.sqlite_metadata_repository import SqliteMetadataRepository
from securesync.main import bootstrap

_SYNC_TIMEOUT = 10.0
_POLL_INTERVAL = 0.1
_CHUNK_SIZE = 64 * 1024

#: Deterministic body of ~768 KB: with 64 KiB chunks that is twelve
#: chunks, which keeps the delta test honest (an edit inside chunk 1
#: must move one chunk, not twelve).
_REPORT_LINES = 16_000
_REPORT_BODY = b"".join(
    f"line {i:05d}: quarterly figures and margin notes\n".encode() for i in range(_REPORT_LINES)
)
_EXPECTED_CHUNKS = math.ceil(len(_REPORT_BODY) / _CHUNK_SIZE)


def _write_config(
    tmp_path: Path, *, device_id: str, base_port: int, with_sync_dir: bool = True
) -> tuple[Path, Path]:
    """Write a real config.yaml; return (config_path, sync_dir)."""
    storage_dir = tmp_path / device_id / "storage"
    sync_dir = tmp_path / device_id / "sync"
    storage_dir.mkdir(parents=True)
    if with_sync_dir:
        sync_dir.mkdir(parents=True)

    config = {
        "device_id": device_id,
        "profile": "testing",
        "storage": {
            "sync_directory": str(sync_dir),
            "database_path": str(storage_dir / "metadata.db"),
            "chunk_repository_path": str(storage_dir / "chunks"),
            "chunk_size": _CHUNK_SIZE,
        },
        "network": {
            "port": base_port,
            "transfer_port": base_port + 1,
            "manifest_port": base_port + 2,
            "discovery_enabled": False,
        },
        "log_level": "INFO",
    }
    config_path = tmp_path / device_id / "config.yaml"
    config_path.write_text(yaml.dump(config))
    return config_path, sync_dir


class _Device:
    """A running bootstrap()'d instance, captured via the on_ready hook."""

    def __init__(self, sync_dir: Path) -> None:
        self.sync_dir = sync_dir
        self.orchestrator: SyncOrchestrator | None = None
        self.task: asyncio.Task[None] | None = None
        self._ready = asyncio.Event()

    def _on_ready(self, orchestrator: SyncOrchestrator) -> None:
        self.orchestrator = orchestrator
        self._ready.set()

    async def wait_ready(self) -> None:
        await asyncio.wait_for(self._ready.wait(), timeout=5)

    async def stop(self) -> None:
        assert self.task is not None
        self.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(self.task, timeout=5)


async def _start_device(config_path: Path, sync_dir: Path) -> _Device:
    device = _Device(sync_dir)
    device.task = asyncio.create_task(bootstrap(str(config_path), on_ready=device._on_ready))
    await device.wait_ready()
    return device


async def _wait_for_file(path: Path, expected: bytes) -> None:
    elapsed = 0.0
    while elapsed < _SYNC_TIMEOUT:
        if path.exists() and path.read_bytes() == expected:  # noqa: ASYNC240
            return
        await asyncio.sleep(_POLL_INTERVAL)
        elapsed += _POLL_INTERVAL
    raise AssertionError(f"{path} did not arrive with the expected bytes within {_SYNC_TIMEOUT}s")


async def _wait_for_baseline(storage_dir: Path, file_path: Path) -> None:
    """Wait until the receiving device's chunk baseline for `file_path` is saved.

    The file is renamed into place one step before its baseline is
    hashed and recorded, and a push or pull that arrives in between
    sees an empty manifest — a race only a test is fast enough to hit.
    """
    repo = FileChunkRepository(storage_dir=storage_dir / "chunks")
    elapsed = 0.0
    while elapsed < _SYNC_TIMEOUT:
        if await asyncio.to_thread(repo.load, file_path) is not None:
            return
        await asyncio.sleep(_POLL_INTERVAL)
        elapsed += _POLL_INTERVAL
    raise AssertionError(f"baseline for {file_path} was not recorded within {_SYNC_TIMEOUT}s")


class TestExplicitSync:
    @pytest.mark.parametrize("named", [True, False])
    async def test_push_moves_a_new_file_and_pins_the_peer(
        self, tmp_path: Path, named: bool
    ) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19710)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19720)

        for path in (config_a, config_b):
            cfg = yaml.safe_load(path.read_text())
            if not named:
                del cfg["device_id"]
            cfg["storage"]["chunk_repository_path"] = str(path.parent / "manifests")
            path.write_text(yaml.safe_dump(cfg))

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            device_b = await _start_device(config_b, sync_b)
            try:
                (sync_a / "report.md").write_bytes(_REPORT_BODY)

                outcomes = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19720, direction="push"
                )

                assert len(outcomes) == 1
                assert outcomes[0].error is None
                assert outcomes[0].transferred_count == _EXPECTED_CHUNKS
                assert outcomes[0].direction == "push"

                await _wait_for_file(sync_b / "report.md", _REPORT_BODY)

                for config, local_file in (
                    (config_a, sync_a / "report.md"),
                    (config_b, sync_b / "report.md"),
                ):
                    repo = FileChunkRepository(storage_dir=config.parent / "manifests")
                    for _ in range(100):
                        if await asyncio.to_thread(repo.load, local_file) is not None:
                            break
                        await asyncio.sleep(_POLL_INTERVAL)
                    else:
                        pytest.fail("baseline not saved in the configured cache")

                # Trust-on-first-use: the handshake pinned device-b's
                # identity into the same trust store the daemon reads.
                trust_file = tmp_path / "device-a" / "storage" / "trusted_peers.json"
                pinned = json.loads(trust_file.read_text())

                def expected_name(config: Path, name: str) -> str:
                    if named:
                        return name
                    from hashlib import sha256

                    return sha256(
                        (config.parent / "storage/identity.public").read_bytes()
                    ).hexdigest()[:32]

                assert set(pinned) == {expected_name(config_b, "device-b")}

                # The receiver recorded the version vector the push
                # carried, not one it invented.
                assert device_b.orchestrator is not None
                meta = await device_b.orchestrator.metadata_repo.get_file_metadata("report.md")
                assert meta is not None
                assert meta.version_vector.counters.get(expected_name(config_a, "device-a")) == 1
            finally:
                await device_b.stop()

    async def test_second_push_transfers_only_the_changed_chunk(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19740)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19750)

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            device_b = await _start_device(config_b, sync_b)
            try:
                (sync_a / "report.md").write_bytes(_REPORT_BODY)
                first = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19750, direction="push"
                )
                assert first[0].transferred_count == _EXPECTED_CHUNKS
                await _wait_for_file(sync_b / "report.md", _REPORT_BODY)
                await _wait_for_baseline(tmp_path / "device-b" / "storage", sync_b / "report.md")

                # Rewrite twenty bytes inside chunk 1 only (chunk 1
                # covers 65536..131071), replacing bytes with exactly
                # as many bytes as were there: everything after chunk 1
                # stays byte-identical, so the delta must be one chunk.
                edited = bytearray(_REPORT_BODY)
                edited[70_000:70_020] = b"REVISED-REVISED-REVI"
                revised = bytes(edited)
                (sync_a / "report.md").write_bytes(revised)

                second = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19750, direction="push"
                )
                assert second[0].error is None
                assert second[0].transferred_count == 1

                await _wait_for_file(sync_b / "report.md", revised)

                assert device_b.orchestrator is not None
                meta = await device_b.orchestrator.metadata_repo.get_file_metadata("report.md")
                assert meta is not None
                assert meta.version_vector.counters.get("device-a") == 2
            finally:
                await device_b.stop()

    async def test_pull_restores_a_deleted_local_copy(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19770)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19780)

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            device_b = await _start_device(config_b, sync_b)
            try:
                # Get the file onto B through a normal push first.
                (sync_a / "report.md").write_bytes(_REPORT_BODY)
                pushed = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19780, direction="push"
                )
                assert pushed[0].transferred_count == _EXPECTED_CHUNKS
                await _wait_for_file(sync_b / "report.md", _REPORT_BODY)
                await _wait_for_baseline(tmp_path / "device-b" / "storage", sync_b / "report.md")

                # Lose the local copy entirely, then pull it back.
                (sync_a / "report.md").unlink()
                pulled = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19780, direction="pull"
                )
                assert pulled[0].error is None
                assert pulled[0].direction == "pull"
                assert pulled[0].transferred_count == _EXPECTED_CHUNKS
                assert (sync_a / "report.md").read_bytes() == _REPORT_BODY

                # The pulled copy carries the peer's version vector.
                repo = SqliteMetadataRepository(tmp_path / "device-a" / "storage" / "metadata.db")
                await repo.connect()
                try:
                    meta = await repo.get_file_metadata("report.md")
                    assert meta is not None
                    assert meta.version_vector.counters.get("device-a") == 1
                finally:
                    await repo.close()
            finally:
                await device_b.stop()

    async def test_push_rejects_paths_outside_the_sync_root(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19790)
        _write_config(tmp_path, device_id="device-b", base_port=19795, with_sync_dir=False)

        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"not in the sync root")

        with pytest.raises(ExplicitSyncError, match="outside this device's sync directory"):
            await sync_paths(str(config_a), [str(outside)], "127.0.0.1", 19795, direction="push")

    async def test_push_reports_an_unreachable_peer(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19800)
        _write_config(tmp_path, device_id="device-b", base_port=19805, with_sync_dir=False)

        (sync_a / "report.md").write_bytes(_REPORT_BODY)

        # Nothing listens on this port.
        with pytest.raises(ExplicitSyncError, match="could not reach"):
            await sync_paths(str(config_a), ["report.md"], "127.0.0.1", 59999, direction="push")

    async def test_interrupted_push_resumes_and_sends_only_the_missing_chunk(
        self, tmp_path: Path
    ) -> None:
        """The full resumable-transfer chain over real TCP (ADR-0032).

        Device-b is seeded with the parked progress of a push that
        "died" after its first chunk: a real partial file holding
        chunk 0's bytes and a real registry record binding it to the
        layout fingerprint device-a will declare. When device-a then
        runs the ordinary `securesync sync --peer push`, the manifest
        exchange hands back the parked inventory, the sender
        re-transmits only chunks 1..11, and the receiver finalizes
        from the union of the parked bytes and the retry.
        """
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19800)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19810)
        storage_b = tmp_path / "device-b" / "storage"

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            # The interrupted attempt's leftovers, exactly as the
            # receiver would have parked them: one chunk received and
            # verified, bookkeeping persisted, no committed file.
            (sync_a / "report.md").write_bytes(_REPORT_BODY)
            strategy = FixedSizeChunkingStrategy(chunk_size=_CHUNK_SIZE)
            reader, hasher = StreamingChunkReader(), SHA256HashProvider()
            collection = await CalculateChunkHashesUseCase(reader, hasher).build_manifest(
                sync_a / "report.md", strategy, chunk_size=_CHUNK_SIZE
            )
            fingerprint = collection_fingerprint(collection)
            destination_b = sync_b / "report.md"
            reconstructor = LocalFileReconstructor()
            partial = reconstructor.begin_partial(destination_b)
            chunking = ChunkFileUseCase(reader, hasher)
            first_chunk = (c async for c in chunking.execute(sync_a / "report.md", strategy))
            first_chunk = await first_chunk.__anext__()
            reconstructor.write_chunk_at_offset(partial, first_chunk)
            registry = PartialTransferRegistry(storage_b / "partial_transfers.json")
            registry.record(
                ParkedPartial(
                    relative_path="report.md",
                    fingerprint=fingerprint,
                    partial_path=str(partial),
                    partial_size=partial.stat().st_size,
                    indices=(0,),
                    version_counters=None,
                    dest_mtime_ns=None,
                    dest_size=None,
                    updated_at=time.time(),
                )
            )

            device_b = await _start_device(config_b, sync_b)
            try:
                outcomes = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19810, direction="push"
                )

                assert outcomes[0].error is None
                # Chunk 0 was already parked on device-b: the retry
                # carries the other eleven, not the whole file.
                assert outcomes[0].transferred_count == _EXPECTED_CHUNKS - 1

                await _wait_for_file(sync_b / "report.md", _REPORT_BODY)
                await _wait_for_baseline(storage_b, sync_b / "report.md")

                # Finalization cleared the parked record: the file is
                # committed, there is nothing left to resume.
                assert (
                    PartialTransferRegistry(storage_b / "partial_transfers.json").snapshot() == {}
                )
                assert list(sync_b.rglob("*.part")) == []
            finally:
                await device_b.stop()


@pytest.mark.parametrize("resume_days", [0, 7])
async def test_repeat_shrink_empty_and_missing_roundtrip(tmp_path: Path, resume_days: int) -> None:
    """Check the bytes and recorded lineage, not merely the sender's exit code."""
    config_a, sync_a = _write_config(tmp_path, device_id="writer", base_port=19831)
    config_b, sync_b = _write_config(tmp_path, device_id="reader", base_port=19841)
    cfg = yaml.safe_load(config_b.read_text())
    cfg["storage"].update({"resume_retention_days": resume_days, "watch_enabled": False})
    config_b.write_text(yaml.safe_dump(cfg))
    receiver = await _start_device(config_b, sync_b)
    try:
        cache = FileChunkRepository(Path(cfg["storage"]["chunk_repository_path"]))
        for name, body in (
            ("new-empty", b""),
            ("report", b"Z" * (_CHUNK_SIZE * 3)),
            ("report", b"X" * _CHUNK_SIZE + b"Z" * _CHUNK_SIZE),
            ("report", b"Z" * _CHUNK_SIZE + b"X" * _CHUNK_SIZE),
            ("report", b"Z" * _CHUNK_SIZE),
            ("report", b""),
        ):
            (sync_a / name).write_bytes(body)
            result = await sync_paths(str(config_a), [name], "127.0.0.1", 19841, direction="push")
            assert result[0].error is None
            await _wait_for_file(sync_b / name, body)
            expected = await CalculateChunkHashesUseCase(
                StreamingChunkReader(), SHA256HashProvider()
            ).build_manifest(
                sync_a / name, FixedSizeChunkingStrategy(_CHUNK_SIZE), chunk_size=_CHUNK_SIZE
            )
            # Bytes are renamed first; wait for the *new* baseline, not a stale row.
            for _ in range(100):
                manifest = await asyncio.to_thread(cache.load, sync_b / name)
                if manifest and collection_fingerprint(manifest) == collection_fingerprint(
                    expected
                ):
                    break
                await asyncio.sleep(_POLL_INTERVAL)
            else:
                pytest.fail("receiver did not record the committed layout")

        (sync_a / "report").write_bytes(b"replace me")
        (sync_a / "absent").write_bytes(b"keep me")
        pulled, missing = await sync_paths(
            str(config_a), ["report", "absent"], "127.0.0.1", 19841, direction="pull"
        )
        assert pulled.error is None and pulled.transferred_count == 0
        assert (sync_a / "report").read_bytes() == b""
        assert missing.error and "no committed manifest" in missing.error
        assert (sync_a / "absent").read_bytes() == b"keep me"
    finally:
        await receiver.stop()


async def test_interrupted_paged_pull_preserves_old_copy_and_retry_commits(tmp_path, monkeypatch):
    from securesync.core.protocol import PacketType
    from securesync.infrastructure.networking import tcp_manifest_exchange as adapter
    from securesync.infrastructure.networking.secure_channel import SecureChannel

    config_a, local = _write_config(tmp_path, device_id="client", base_port=19861)
    config_b, remote = _write_config(tmp_path, device_id="server", base_port=19871)
    before = b"keep my local file"
    original = b"".join(bytes([i]) * _CHUNK_SIZE for i in range(6))
    (local / "data").write_bytes(before)
    (remote / "data").write_bytes(original)
    collection = await CalculateChunkHashesUseCase(
        StreamingChunkReader(), SHA256HashProvider()
    ).build_manifest(
        remote / "data", FixedSizeChunkingStrategy(_CHUNK_SIZE), chunk_size=_CHUNK_SIZE
    )
    FileChunkRepository(config_b.parent / "storage/chunks").save(collection)
    # Force regular small pages; disconnect only after the first complete
    # encrypted response, not at handshake or manifest lookup.
    monkeypatch.setattr(adapter, "_PULL_PAGE_BYTES", 2 * _CHUNK_SIZE + 1024)
    seal = SecureChannel.seal
    interrupted = False

    def disconnect_once(channel, session, kind, payload):
        nonlocal interrupted
        if kind is PacketType.CHUNK_DATA and payload.get("chunk_page") == 1 and not interrupted:
            interrupted = True
            raise ConnectionResetError("simulated disconnect after first page")
        return seal(channel, session, kind, payload)

    monkeypatch.setattr(SecureChannel, "seal", disconnect_once)
    device = await _start_device(config_b, remote)
    try:

        async def pull():
            return (
                await sync_paths(str(config_a), ["data"], "127.0.0.1", 19871, direction="pull")
            )[0]

        failed = await pull()
        assert interrupted and failed.error is not None
        assert (local / "data").read_bytes() == before
        assert await asyncio.to_thread(lambda: list(local.iterdir())) == [local / "data"]
        retried = await pull()
        assert retried.error is None and retried.transferred_count == 6
        assert (local / "data").read_bytes() == original
    finally:
        await device.stop()


async def test_explicit_sync_honors_bandwidth_and_compression(tmp_path, monkeypatch):
    from securesync.core.protocol import PacketType
    from securesync.infrastructure.networking.secure_channel import SecureChannel
    from securesync.shared.rate_limit import TokenBucketRateLimiter

    client, shared = _write_config(tmp_path, device_id="client", base_port=19881)
    server, remote = _write_config(tmp_path, device_id="server", base_port=19891)
    cfg = yaml.safe_load(client.read_text())
    cfg["network"].update({"bandwidth_limit_mib_s": 1, "compression_enabled": False})
    client.write_text(yaml.safe_dump(cfg))
    # Three identical positions are one requested digest. The pull must reserve
    # all three positions once, without requesting that digest twice.
    body = b"x" * (3 * _CHUNK_SIZE)
    (shared / "policy").write_bytes(body)
    charges = []
    original_acquire = TokenBucketRateLimiter.acquire

    async def acquire(bucket, count):
        charges.append(count)
        await original_acquire(bucket, count)

    sealed = SecureChannel.seal
    negotiated = []

    def watch(channel, session, packet_type, payload):
        if packet_type is PacketType.CHUNK_DATA:
            negotiated.append(session.peer_compression)
        return sealed(channel, session, packet_type, payload)

    monkeypatch.setattr(TokenBucketRateLimiter, "acquire", acquire)
    monkeypatch.setattr(SecureChannel, "seal", watch)
    device = await _start_device(server, remote)
    try:
        sent = await sync_paths(str(client), ["policy"], "127.0.0.1", 19891, direction="push")
        assert sent[0].error is None and charges == [_CHUNK_SIZE] * 3
        await _wait_for_file(remote / "policy", body)
        await _wait_for_baseline(server.parent / "storage", remote / "policy")
        (shared / "policy").unlink()
        charges.clear()
        received = await sync_paths(str(client), ["policy"], "127.0.0.1", 19891, direction="pull")
        assert received[0].error is None and received[0].transferred_count == 3
        assert sum(charges) == len(body) and len(charges) == 2
        assert (shared / "policy").read_bytes() == body
        assert negotiated and not any(negotiated)
    finally:
        await device.stop()
