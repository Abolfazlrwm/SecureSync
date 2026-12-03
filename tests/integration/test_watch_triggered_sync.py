"""Integration test: the daemon's filesystem watcher syncs changes as they happen.

One real ``bootstrap()``'d instance (A) watches its sync directory with
the real ``watchdog`` adapter; a second real instance (B) receives over
real TCP with real crypto — the same production path
``tests/integration/test_end_to_end_sync.py`` covers for the
discovery-triggered push, driven here by the watcher instead.

The seam: mDNS itself is not exercised (real multicast is unavailable
in CI and has its own dedicated test), so B is registered in A's peer
repository by calling ``DiscoverPeersUseCase.on_peer_discovered``
directly — the exact entry point ``MdnsDiscoveryService`` invokes in
production. Everything downstream of "a peer is online" — session
handshake, manifest exchange, delta computation, chunk transfer,
autonomous reconstruction on B — is the real code.

What this test proves that no other test does: a file written into a
running daemon's sync directory is synced without anyone calling a
use case by hand, and a file deleted from it vanishes from the peer
through the same watcher-driven path — tombstone, FILE_DELETE
notification over real TCP with real crypto, receiver-side policy
(ADR-0028), and reconstruction-free removal on the far end.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from unittest.mock import patch

import yaml

from securesync.application.orchestration import SyncOrchestrator
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.main import bootstrap

_SYNC_TIMEOUT = 20.0
_POLL_INTERVAL = 0.1


def _write_config(tmp_path: Path, *, device_id: str, base_port: int) -> tuple[Path, Path]:
    """Write a real config.yaml for one device; return (config_path, sync_dir)."""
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
            "chunk_size": 64 * 1024,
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
    """Start one real instance in the background and wait for it to be ready."""
    device = _Device(sync_dir)
    device.task = asyncio.create_task(bootstrap(str(config_path), on_ready=device._on_ready))
    await device.wait_ready()
    return device


async def _poll_until(predicate, description: str) -> None:
    """Poll an async ``predicate`` until true or the sync timeout."""
    elapsed = 0.0
    while elapsed < _SYNC_TIMEOUT:
        if await predicate():
            return
        await asyncio.sleep(_POLL_INTERVAL)
        elapsed += _POLL_INTERVAL
    raise AssertionError(f"timed out after {_SYNC_TIMEOUT}s waiting for {description}")


async def test_watched_changes_sync_to_a_running_peer(tmp_path: Path) -> None:
    config_a, sync_a = _write_config(tmp_path, device_id="device-a", base_port=19710)
    config_b, sync_b = _write_config(tmp_path, device_id="device-b", base_port=19720)

    with (
        patch("securesync.infrastructure.networking.mdns_discovery.Zeroconf"),
        patch("securesync.infrastructure.networking.mdns_discovery.ServiceBrowser"),
    ):
        device_a = await _start_device(config_a, sync_a)
        device_b = await _start_device(config_b, sync_b)
        try:
            assert device_a.orchestrator is not None
            assert device_b.orchestrator is not None

            # Make B known-and-online in A's peer repository — the same
            # state mDNS discovery produces in production, entered at
            # its public use-case seam because CI sandboxes have no
            # multicast. B's daemon is fully up, so the handshake and
            # transfer below hit real listening sockets.
            peer_b = Peer(
                identity=PeerIdentity(
                    device_id="device-b", hostname="device-b-host", fingerprint="n/a"
                ),
                address=PeerAddress(ip_address="127.0.0.1", port=19720),
                capabilities=PeerCapabilities(version="1.0"),
            )
            await device_a.orchestrator.discovery_use_case.on_peer_discovered(peer_b)

            # --- 1. A brand-new file appears in A's sync directory. ---
            # Nobody calls any use case; the watcher must notice it.
            content_v1 = b"watcher integration test, first version\n" * 40
            (sync_a / "watched.txt").write_bytes(content_v1)

            async def _b_has_v1() -> bool:
                path = sync_b / "watched.txt"
                return path.exists() and path.read_bytes() == content_v1

            await _poll_until(_b_has_v1, "watched.txt (v1) arriving on B")

            async def _b_metadata_recorded() -> bool:
                assert device_b.orchestrator is not None
                meta = await device_b.orchestrator.metadata_repo.get_file_metadata("watched.txt")
                return meta is not None and meta.version_vector.counters.get("device-a") == 1

            await _poll_until(_b_metadata_recorded, "B recording the pushed version")

            # --- 2. The file is edited on A: only the delta should move. ---
            content_v2 = b"watcher integration test, second version\n" * 40
            (sync_a / "watched.txt").write_bytes(content_v2)

            async def _b_has_v2() -> bool:
                path = sync_b / "watched.txt"
                return path.exists() and path.read_bytes() == content_v2

            await _poll_until(_b_has_v2, "watched.txt (v2) arriving on B")

            # --- 3. The file is deleted on A: B's copy disappears too. ---
            # The watcher turns the deletion into a tombstone, the
            # tombstone is propagated over the real TCP manifest
            # exchange, and B's delete applier removes its copy (its
            # recorded version is causally older than A's tombstone).
            (sync_a / "watched.txt").unlink()

            async def _a_tombstoned() -> bool:
                assert device_a.orchestrator is not None
                meta = await device_a.orchestrator.metadata_repo.get_file_metadata("watched.txt")
                return meta is not None and meta.is_deleted

            await _poll_until(_a_tombstoned, "A recording the deletion as a tombstone")

            async def _b_copy_removed() -> bool:
                assert device_b.orchestrator is not None
                meta = await device_b.orchestrator.metadata_repo.get_file_metadata("watched.txt")
                return not (sync_b / "watched.txt").exists() and (
                    meta is not None and meta.is_deleted
                )

            await _poll_until(
                _b_copy_removed,
                "B learning about the deletion and removing its copy",
            )
        finally:
            await device_a.stop()
            await device_b.stop()
