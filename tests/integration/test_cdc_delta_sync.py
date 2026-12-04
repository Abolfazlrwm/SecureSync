"""End-to-end regression test: content-defined chunking plus a length-changing edit.

ADR-0034 exists because of exactly the scenario this file pins: a
content-defined (CDC) layout keeps the digests of every chunk behind an
insertion — boundaries follow the bytes — while shifting all their
offsets. A delta push that omits chunks by digest alone, combined with a
receiver that fills unsent regions from its existing file, silently
committed corrupted bytes (the file grew by the insertion's length, but
everything behind the edited region sat 1016 bytes early, and the tail
was stale). Both directions are pinned here over real TCP against a real
bootstrap()'d daemon, with the layout announcement, placement and
verification the fix added: an edit that shifts the layout still moves
only the edited region across the wire, and the receiver ends up
byte-identical to the sender — not merely still-running.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
from pathlib import Path
from unittest.mock import patch

import yaml

from securesync.application.orchestration import SyncOrchestrator
from securesync.explicit_sync import sync_paths
from securesync.main import bootstrap

_SYNC_TIMEOUT = 10.0
_POLL_INTERVAL = 0.1
_CDC_AVG_CHUNK_SIZE = 64 * 1024

#: Deterministic high-entropy body (~768 KB, twelve-ish CDC chunks at a
#: 64 KiB target): sha256-chained blocks. High entropy matters — CDC
#: boundaries follow the bytes, and low-entropy content can fall back to
#: hard max-size cuts where the whole layout shifts with every edit.
#: The chained-digest construction is deterministic across machines, so
#: the chunk counts asserted below are properties of the algorithm, not
#: of this machine.
_REPORT_SIZE = 768 * 1024


def _high_entropy_body(size: int) -> bytes:
    """Deterministic high-entropy bytes: a sha256 hash chain."""
    out = bytearray()
    seed = b"securesync-cdc-regression-seed"
    while len(out) < size:
        seed = hashlib.sha256(seed).digest()
        out.extend(seed)
    return bytes(out[:size])


_REPORT_BODY = _high_entropy_body(_REPORT_SIZE)
#: The insertion shifts every chunk behind it by exactly this many
#: bytes; with content-defined boundaries their digests must survive.
_INSERTION = b"CONFIDENTIAL - " + b"x" * 1000 + b"\n"
_EDITED_BODY = _INSERTION + _REPORT_BODY


def _write_config(tmp_path: Path, *, device_id: str, base_port: int) -> tuple[Path, Path]:
    """Write a real CDC-configured config.yaml; return (config_path, sync_dir)."""
    storage_dir = tmp_path / device_id / "storage"
    sync_dir = tmp_path / device_id / "sync"
    storage_dir.mkdir(parents=True)
    sync_dir.mkdir(parents=True)

    config = {
        "device_id": device_id,
        "profile": "testing",
        "storage": {
            "sync_directory": str(sync_dir),
            "database_path": str(storage_dir / "metadata.db"),
            "chunk_repository_path": str(storage_dir / "chunks"),
            "chunk_size": _CDC_AVG_CHUNK_SIZE,
            "chunking_strategy": "content-defined",
            "cdc_avg_chunk_size": _CDC_AVG_CHUNK_SIZE,
        },
        "network": {
            "port": base_port,
            "transfer_port": base_port + 1,
            "manifest_port": base_port + 2,
            "discovery_enabled": False,
        },
        "log_level": "DEBUG",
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
    """Wait until the device's chunk baseline for `file_path` is saved.

    The file is renamed into place one step before its baseline is
    hashed and recorded, and a pull that arrives in between sees an
    empty manifest — a race only a test is fast enough to hit (the
    same guard test_explicit_sync uses).
    """
    from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository

    repo = FileChunkRepository(storage_dir=storage_dir / "chunks")
    elapsed = 0.0
    while elapsed < _SYNC_TIMEOUT:
        if await asyncio.to_thread(repo.load, file_path) is not None:
            return
        await asyncio.sleep(_POLL_INTERVAL)
        elapsed += _POLL_INTERVAL
    raise AssertionError(f"baseline for {file_path} was not recorded within {_SYNC_TIMEOUT}s")


class TestCdcDeltaSync:
    """A length-changing edit under CDC must sync correctly, not corrupt."""

    async def test_cdc_push_survives_an_insertion_at_the_start(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19810)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19820)

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            device_b = await _start_device(config_b, sync_b)
            try:
                (sync_a / "report.md").write_bytes(_REPORT_BODY)

                first = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19820, direction="push"
                )
                assert len(first) == 1
                assert first[0].error is None
                assert first[0].transferred_count > 1, "the seed push should be a full push"
                await _wait_for_file(sync_b / "report.md", _REPORT_BODY)
                await _wait_for_baseline(tmp_path / "device-b" / "storage", sync_b / "report.md")

                # The edit: 1 KiB inserted at the very start — the worst
                # case for fixed boundaries (everything re-sends) and
                # the showcase case for content-defined ones (only the
                # first chunk's digest changes).
                (sync_a / "report.md").write_bytes(_EDITED_BODY)
                second = await sync_paths(
                    str(config_a), ["report.md"], "127.0.0.1", 19820, direction="push"
                )
                assert len(second) == 1
                assert second[0].error is None, second[0].error
                # Layout locality: the shifted chunks are re-placed from
                # held content, so only the edited region crosses the
                # wire. Exactly one chunk differs here because CDC cuts
                # are content-triggered and the insertion shifts every
                # boundary by exactly its length.
                assert second[0].transferred_count == 1, (
                    f"expected the delta push to move one chunk, "
                    f"moved {second[0].transferred_count}"
                )

                # The corruption assertion: the receiver's copy is
                # byte-identical to the sender's, not merely present.
                await _wait_for_file(sync_b / "report.md", _EDITED_BODY)
            finally:
                await device_b.stop()

    async def test_cdc_pull_applies_an_insertion_from_the_peer(self, tmp_path: Path) -> None:
        config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19830)
        config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19840)

        with (
            patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
            patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
        ):
            device_a = await _start_device(config_a, sync_a)
            try:
                # Get v1 onto the daemon through a normal push: the
                # receiver records its baseline from disk, the sender
                # records its own from the push.
                (sync_b / "report.md").write_bytes(_REPORT_BODY)
                pushed = await sync_paths(
                    str(config_b), ["report.md"], "127.0.0.1", 19830, direction="push"
                )
                assert pushed[0].error is None
                await _wait_for_file(sync_a / "report.md", _REPORT_BODY)
                await _wait_for_baseline(tmp_path / "device-a" / "storage", sync_a / "report.md")

                # The pulling side's local copy diverges: an insertion
                # shifts every chunk behind it while their digests —
                # and therefore the peer's served layout — stay put.
                # An explicit pull means the remote version wins, so
                # the insertion must be *removed* again by the pull,
                # with only the edited region crossing the wire.
                (sync_b / "report.md").write_bytes(_EDITED_BODY)
                pulled = await sync_paths(
                    str(config_b), ["report.md"], "127.0.0.1", 19830, direction="pull"
                )
                assert len(pulled) == 1
                assert pulled[0].error is None, pulled[0].error
                assert pulled[0].direction == "pull"
                # Placement: eleven shifted chunks come from the local
                # copy; only the edited region crosses the wire.
                assert pulled[0].transferred_count == 1, (
                    f"expected the pull to fetch one chunk, "
                    f"fetched {pulled[0].transferred_count}"
                )
                assert sync_b.joinpath("report.md").read_bytes() == _REPORT_BODY
            finally:
                await device_a.stop()
