"""Unit tests for the SecureSync CLI (presentation/cli.py).

Every command that touches "the user's home directory" is redirected
to a pytest ``tmp_path`` via monkeypatching ``Path.home`` — no test
here reads or writes anything under the real home directory.
"""

from __future__ import annotations

import contextlib
import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from securesync.presentation.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _fake_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Redirect every ``Path.home()`` call in the CLI to a temp directory.

    ``_load_config``, ``peers``, ``init``'s default ``--storage-dir``,
    and ``trust``'s default all resolve through ``Path.home()`` (either
    directly or via the ``~`` in their default option values, which
    ``Path.expanduser()`` also consults). Patching ``Path.home`` covers
    both call shapes.
    """
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    # Also keep cwd-based config lookup (the second candidate in
    # `_load_config`) out of the real working directory.
    monkeypatch.chdir(tmp_path)
    return tmp_path


class TestConfigCommand:
    def test_no_config_file_exits_with_error(self) -> None:
        result = runner.invoke(app, ["config"])

        assert result.exit_code == 1
        assert "No config file found" in result.stdout
        assert "securesync init" in result.stdout

    def test_shows_redacted_device_id_by_default(self, _fake_home: Path) -> None:
        config_dir = _fake_home / ".securesync"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yaml").write_text(
            yaml.dump({"device_id": "abcdef1234567890", "log_level": "INFO"})
        )

        result = runner.invoke(app, ["config"])

        assert result.exit_code == 0
        payload = json.loads(result.stdout)
        assert payload["device_id"] == "abcd..."
        assert payload["log_level"] == "INFO"

    def test_show_keys_flag_reveals_full_device_id(self, _fake_home: Path) -> None:
        config_dir = _fake_home / ".securesync"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yaml").write_text(yaml.dump({"device_id": "abcdef1234567890"}))

        result = runner.invoke(app, ["config", "--show-keys"])

        assert result.exit_code == 0
        payload = json.loads(result.stdout)
        assert payload["device_id"] == "abcdef1234567890"

    def test_config_without_device_id_is_unaffected_by_redaction(self, _fake_home: Path) -> None:
        config_dir = _fake_home / ".securesync"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yaml").write_text(yaml.dump({"log_level": "DEBUG"}))

        result = runner.invoke(app, ["config"])

        assert result.exit_code == 0
        payload = json.loads(result.stdout)
        assert payload == {"log_level": "DEBUG"}


class TestPeersCommand:
    def test_no_trusted_peers_file(self) -> None:
        result = runner.invoke(app, ["peers"])

        assert result.exit_code == 0
        assert "No trust store" in result.stdout
        assert "trust-on-first-use" in result.stdout

    def test_lists_trusted_peers_with_truncated_key(self, _fake_home: Path) -> None:
        storage = _fake_home / ".securesync"
        storage.mkdir(parents=True)
        (storage / "trusted_peers.json").write_text(
            json.dumps({"device-a": "0123456789abcdef", "device-b": "fedcba9876543210"})
        )

        result = runner.invoke(app, ["peers"])

        assert result.exit_code == 0
        assert "device-a: 01234567..." in result.stdout
        assert "device-b: fedcba98..." in result.stdout

    def test_reads_trust_store_next_to_the_configured_database(self, _fake_home: Path) -> None:
        """With a config present, the store sits beside its database.

        Same rule as the daemon and `sync --peer`; the home-directory
        location is only the no-config fallback.
        """
        (Path.cwd() / "config.yaml").write_text(
            yaml.dump(
                {
                    "device_id": "laptop",
                    "storage": {"database_path": "storage/metadata.db"},
                }
            )
        )
        storage = _fake_home / "storage"
        storage.mkdir(parents=True)
        (storage / "trusted_peers.json").write_text(json.dumps({"nas": "ab" * 32}))
        # A decoy at the fallback location must be ignored.
        legacy = _fake_home / ".securesync"
        legacy.mkdir()
        (legacy / "trusted_peers.json").write_text(json.dumps({"stranger": "cd" * 32}))

        result = runner.invoke(app, ["peers"])

        assert result.exit_code == 0
        assert "nas: abababab..." in result.stdout
        assert "stranger" not in result.stdout

    def test_explicit_config_flag_selects_that_store(self, _fake_home: Path) -> None:
        home = _fake_home / ".securesync"
        home.mkdir()
        (home / "config.yaml").write_text(
            yaml.safe_dump({"storage": {"database_path": "decoy/db"}})
        )
        device_dir = _fake_home / "other-device"
        device_dir.mkdir()
        (device_dir / "config.yaml").write_text(
            yaml.dump(
                {
                    "device_id": "nas",
                    "storage": {"database_path": str(device_dir / "storage" / "metadata.db")},
                }
            )
        )
        trust_dir = device_dir / "storage"
        trust_dir.mkdir()
        (trust_dir / "trusted_peers.json").write_text(json.dumps({"laptop": "ab" * 32}))

        result = runner.invoke(app, ["peers", "-c", str(device_dir / "config.yaml")])

        assert result.exit_code == 0
        assert "laptop: abababab..." in result.stdout


def test_missing_explicit_peer_config_does_not_fall_back() -> None:
    result = runner.invoke(app, ["peers", "-c", "no-such-config.yaml"])
    assert result.exit_code == 1
    assert "no-such-config.yaml" in result.output


class TestSyncCommand:
    def test_requires_peer_option(self) -> None:
        result = runner.invoke(app, ["sync", "a.txt"])

        assert result.exit_code != 0
        assert "--peer" in result.output

    def test_reports_each_pushed_file(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_run_sync(
            config_path: str,
            paths: list[str],
            peer_host: str,
            peer_port: int,
            *,
            direction: str,
        ) -> list[object]:
            captured["paths"] = paths
            captured["host"] = peer_host
            captured["port"] = peer_port
            captured["direction"] = direction
            from securesync.explicit_sync import FileSyncOutcome

            return [
                FileSyncOutcome(relative_path="a.txt", direction="push", transferred_count=3),
                FileSyncOutcome(relative_path="b/c.txt", direction="push", transferred_count=0),
            ]

        monkeypatch.setattr("securesync.explicit_sync.run_sync", fake_run_sync)
        result = runner.invoke(app, ["sync", "a.txt", "b/c.txt", "--peer", "192.168.1.20:22000"])

        assert result.exit_code == 0
        assert captured["paths"] == ["a.txt", "b/c.txt"]
        assert captured["host"] == "192.168.1.20"
        assert captured["port"] == 22000
        assert captured["direction"] == "push"
        assert "a.txt: pushed to peer (3 chunk(s) transferred)" in result.stdout
        assert "b/c.txt: pushed to peer (0 chunk(s) transferred)" in result.stdout

    def test_reports_a_failed_file_and_exits_nonzero(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from securesync.explicit_sync import FileSyncOutcome

        def fake_run_sync(
            config_path: str,
            paths: list[str],
            peer_host: str,
            peer_port: int,
            *,
            direction: str,
        ) -> list[object]:
            return [FileSyncOutcome(relative_path="a.txt", direction="push", error="boom")]

        monkeypatch.setattr("securesync.explicit_sync.run_sync", fake_run_sync)
        result = runner.invoke(app, ["sync", "a.txt", "--peer", "h:22000"])

        assert result.exit_code != 0
        assert "a.txt: failed (boom)" in result.output

    def test_rejects_a_malformed_peer(self) -> None:
        result = runner.invoke(app, ["sync", "a.txt", "--peer", "no-port-here"])

        assert result.exit_code != 0
        assert "HOST:PORT" in result.output


class TestPullCommand:
    def test_pull_requires_peer_option(self) -> None:
        result = runner.invoke(app, ["pull", "a.txt"])

        assert result.exit_code != 0
        assert "--peer" in result.output

    def test_reports_each_pulled_file(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_run_sync(
            config_path: str,
            paths: list[str],
            peer_host: str,
            peer_port: int,
            *,
            direction: str,
        ) -> list[object]:
            captured["direction"] = direction
            captured["paths"] = paths
            from securesync.explicit_sync import FileSyncOutcome

            return [FileSyncOutcome(relative_path="a.txt", direction="pull", transferred_count=4)]

        monkeypatch.setattr("securesync.explicit_sync.run_sync", fake_run_sync)
        result = runner.invoke(app, ["pull", "a.txt", "--peer", "127.0.0.1:22010"])

        assert result.exit_code == 0
        assert captured["direction"] == "pull"
        assert captured["paths"] == ["a.txt"]
        assert "a.txt: pulled from peer (4 chunk(s) transferred)" in result.stdout

    def test_pull_requires_at_least_one_path(self) -> None:
        result = runner.invoke(app, ["pull", "--peer", "h:22000"])

        assert result.exit_code != 0


class TestInitCommand:
    def test_generates_identity_and_config(self, tmp_path: Path) -> None:
        target = tmp_path / "device-storage"

        result = runner.invoke(app, ["init", "--storage-dir", str(target)])

        assert result.exit_code == 0
        assert (target / "identity.private").exists()
        assert (target / "config.yaml").exists()
        assert "Fingerprint:" in result.stdout

        written = yaml.safe_load((target / "config.yaml").read_text())
        from hashlib import sha256

        assert (
            written["device_id"]
            == sha256((target / "identity.public").read_bytes()).hexdigest()[:32]
        )
        assert written["network"]["port"] == 8080

    def test_init_is_idempotent_and_reuses_identity(self, tmp_path: Path) -> None:
        target = tmp_path / "device-storage"

        first = runner.invoke(app, ["init", "--storage-dir", str(target)])
        config = target / "config.yaml"
        custom = b"# Managed by the operator\ndevice_id: custom-node\n"
        config.write_bytes(custom)
        second = runner.invoke(app, ["init", "--storage-dir", str(target)])
        assert config.read_bytes() == custom

        assert first.exit_code == 0
        assert second.exit_code == 0
        # Same identity file -> same fingerprint reported both times.
        first_fp = [line for line in first.stdout.splitlines() if "Fingerprint" in line]
        second_fp = [line for line in second.stdout.splitlines() if "Fingerprint" in line]
        assert first_fp == second_fp


class TestTrustCommand:
    def test_no_trust_file_exits_with_error(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["trust", "device-a", "--storage-dir", str(tmp_path / "nope")])

        assert result.exit_code == 1
        assert "No trusted peers file found" in result.stdout

    def test_unknown_device_exits_with_error(self, tmp_path: Path) -> None:
        storage = tmp_path / "storage"
        storage.mkdir()
        (storage / "trusted_peers.json").write_text(json.dumps({"device-a": "abcd1234"}))

        result = runner.invoke(app, ["trust", "device-unknown", "--storage-dir", str(storage)])

        assert result.exit_code == 1
        assert "not in the trust store" in result.stdout
        # Untouched: the known device is still there.
        assert json.loads((storage / "trusted_peers.json").read_text()) == {"device-a": "abcd1234"}

    def test_removes_known_device(self, tmp_path: Path) -> None:
        storage = tmp_path / "storage"
        storage.mkdir()
        (storage / "trusted_peers.json").write_text(
            json.dumps({"device-a": "abcd1234", "device-b": "ef567890"})
        )

        result = runner.invoke(app, ["trust", "device-a", "--storage-dir", str(storage)])

        assert result.exit_code == 0
        assert "Trust reset for device: device-a" in result.stdout
        remaining = json.loads((storage / "trusted_peers.json").read_text())
        assert remaining == {"device-b": "ef567890"}


class TestDaemonCommand:
    def test_daemon_reports_bootstrap_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A failure inside bootstrap() is caught and reported, not a raw traceback."""

        async def _boom(_config_path: str) -> None:
            raise RuntimeError("boom")

        monkeypatch.setattr("securesync.main.bootstrap", _boom)

        result = runner.invoke(app, ["daemon", "--config", "config.yaml"])

        assert result.exit_code == 1
        # typer.echo(err=True) writes to stderr. click >= 8.2 keeps it in
        # result.stderr; older versions mix it into result.output instead,
        # so check both to stay independent of the installed click version.
        combined = result.output
        with contextlib.suppress(ValueError):
            combined += result.stderr
        assert "Error: boom" in combined

    def test_daemon_handles_keyboard_interrupt_cleanly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Ctrl+C during the daemon run exits cleanly instead of a traceback."""

        async def _interrupted(_config_path: str) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr("securesync.main.bootstrap", _interrupted)

        result = runner.invoke(app, ["daemon"])

        assert result.exit_code == 0
        assert "Shutting down..." in result.stdout


class TestVersionAndHelp:
    def test_version_flag(self) -> None:
        result = runner.invoke(app, ["--version"])

        assert result.exit_code == 0
        assert "securesync" in result.stdout

    def test_version_flag_falls_back_when_package_metadata_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An editable/uninstalled checkout shouldn't crash `--version`."""

        def _raise_not_found(_name: str) -> str:
            raise ModuleNotFoundError("no metadata")

        monkeypatch.setattr("importlib.metadata.version", _raise_not_found)

        result = runner.invoke(app, ["--version"])

        assert result.exit_code == 0
        assert "securesync (version unknown)" in result.stdout

    def test_no_subcommand_shows_help(self) -> None:
        result = runner.invoke(app, [])

        assert result.exit_code == 0
        assert "Run 'securesync <command> --help'" in result.stdout


class TestStatusCommand:
    """`securesync status` reads disk state only — never the network."""

    def _write_config(
        self,
        tmp_path: Path,
        network: dict | None = None,
        device_id: str | None = "status-device",
    ) -> None:
        config = {
            "device_id": device_id,
            "storage": {
                "sync_directory": "sync",
                "database_path": "storage/metadata.db",
                "chunk_repository_path": "storage/chunks",
            },
            "network": network or {},
        }
        (tmp_path / "config.yaml").write_text(yaml.dump(config))

    def _seed_store(self, tmp_path: Path, db_rel: str = "storage/metadata.db") -> None:
        """Create a real metadata store with live files and a tombstone."""
        import asyncio
        from datetime import UTC, datetime, timedelta

        from securesync.domain.conflict import VersionVector
        from securesync.domain.metadata import FileMetadata
        from securesync.infrastructure.metadata.sqlite_metadata_repository import (
            SqliteMetadataRepository,
            SqliteTombstoneAckRepository,
        )

        (tmp_path / "storage").mkdir(parents=True, exist_ok=True)

        async def build() -> None:
            db_path = str(tmp_path / db_rel)
            metadata = SqliteMetadataRepository(db_path)
            await metadata.connect()
            await metadata.save_file_metadata(
                FileMetadata(
                    "report.md",
                    VersionVector({"status-device": 3}),
                    datetime.now(UTC),
                )
            )
            await metadata.save_file_metadata(
                FileMetadata(
                    "notes.txt",
                    VersionVector({"status-device": 1, "other": 2}),
                    datetime.now(UTC),
                )
            )
            await metadata.save_file_metadata(
                FileMetadata(
                    "gone.bin",
                    VersionVector({"status-device": 2}),
                    datetime.now(UTC) - timedelta(days=40),
                    is_deleted=True,
                )
            )
            await metadata.close()

            acks = SqliteTombstoneAckRepository(db_path)
            await acks.connect()
            await acks.record_ack("gone.bin", "status-device", "applied")
            await acks.record_ack("gone.bin", "peer-b", "already_deleted")
            await acks.close()

        asyncio.run(build())

    def test_no_config_file_exits_with_error(self) -> None:
        result = runner.invoke(app, ["status"])

        assert result.exit_code == 1
        assert "No config file" in result.stdout
        assert "securesync init" in result.stdout

    def test_reports_missing_store_without_creating_it(self, _fake_home: Path) -> None:
        self._write_config(_fake_home)

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "Metadata store: not found" in result.stdout
        # Read-only: no database may be created by asking for status.
        assert not (_fake_home / "storage" / "metadata.db").exists()

    def test_summarizes_files_tombstones_storage_and_peers(self, _fake_home: Path) -> None:
        self._write_config(_fake_home)
        self._seed_store(_fake_home)
        (_fake_home / "storage" / "chunks").mkdir(parents=True)
        (_fake_home / "storage" / "chunks" / "manifest.json").write_text("{}")
        (_fake_home / "sync").mkdir()
        (_fake_home / "sync" / "report.md").write_bytes(b"x" * 2048)
        # The trust store lives next to the configured database — the
        # same location the daemon's TOFU pin writes it.
        (_fake_home / "storage" / "trusted_peers.json").write_text(
            json.dumps({"peer-b": "ab" * 32, "peer-c": "cd" * 32})
        )

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "tracked: 3 (2 live, 1 tombstoned)" in result.stdout
        assert "chunk baselines: 0 file(s), 0 chunks (from the chunk cache)" in result.stdout
        assert "Tombstone acknowledgements (ADR-0030)" in result.stdout
        assert "recorded: 2" in result.stdout
        assert "oldest" in result.stdout and "newest" in result.stdout
        # Path separators render natively per platform (backslash on
        # Windows), so the assertions below avoid hardcoded ones.
        assert "chunk cache:" in result.stdout
        assert "(1 files," in result.stdout
        assert "sync dir: sync (1 files," in result.stdout
        assert "Trusted peers: 2" in result.stdout
        assert "online state lives in the running daemon" in result.stdout

    def test_trust_store_comes_from_the_configured_storage_dir(self, _fake_home: Path) -> None:
        """The home-directory default must not shadow the config's store.

        The daemon and `sync --peer` pin peers next to the configured
        database; status reading `~/.securesync` instead would report
        zero trusted peers for a device that has pinned one (and could
        show a peer this device never met).
        """
        self._write_config(_fake_home)
        self._seed_store(_fake_home)
        (_fake_home / "sync").mkdir()
        # A pinned peer in the config's storage dir...
        (_fake_home / "storage").mkdir(exist_ok=True)
        (_fake_home / "storage" / "trusted_peers.json").write_text(json.dumps({"nas": "ab" * 32}))
        # ...and a decoy in the historic home location.
        legacy = _fake_home / ".securesync"
        legacy.mkdir()
        (legacy / "trusted_peers.json").write_text(json.dumps({"stranger": "cd" * 32}))

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "Trusted peers: 1" in result.stdout
        assert "nas" in result.stdout
        assert "stranger" not in result.stdout

    def test_files_flag_lists_each_tracked_file(self, _fake_home: Path) -> None:
        self._write_config(_fake_home)
        self._seed_store(_fake_home)

        result = runner.invoke(app, ["status", "-c", "config.yaml", "--files"])

        assert result.exit_code == 0
        assert "Per-file" in result.stdout
        assert "gone.bin" in result.stdout and "tombstoned" in result.stdout
        assert "report.md" in result.stdout and "live" in result.stdout
        assert "notes.txt" in result.stdout

    def test_reports_store_without_daemon_only_tables(self, _fake_home: Path) -> None:
        """A device that has only ever pushed never ran the daemon, so its
        store has no ``tombstone_acks`` table (only the daemon bootstrap
        creates it). status is read-only: it adapts to the schema it
        finds instead of crashing or creating anything.

        Regression: the two-device demo pushed with the CLI, then asked
        for status, and the summary crashed with ``no such table:
        tombstone_acks``.
        """
        self._write_config(_fake_home)

        import asyncio
        from datetime import UTC, datetime

        from securesync.domain.conflict import VersionVector
        from securesync.domain.metadata import FileMetadata
        from securesync.infrastructure.metadata.sqlite_metadata_repository import (
            SqliteMetadataRepository,
        )

        (_fake_home / "storage").mkdir(parents=True, exist_ok=True)

        async def build() -> None:
            metadata = SqliteMetadataRepository(str(_fake_home / "storage" / "metadata.db"))
            await metadata.connect()
            await metadata.save_file_metadata(
                FileMetadata(
                    "report.md",
                    VersionVector({"laptop": 2}),
                    datetime.now(UTC),
                )
            )
            await metadata.close()

        asyncio.run(build())

        result = runner.invoke(app, ["status", "-c", "config.yaml", "--files"])

        assert result.exit_code == 0
        assert "tracked: 1 (1 live, 0 tombstoned)" in result.stdout
        # No daemon has ever run here, so there are no acknowledgements.
        assert "Tombstone acknowledgements" not in result.stdout
        assert "report.md" in result.stdout and "live" in result.stdout

    def test_chunk_baselines_come_from_the_chunk_cache(self, _fake_home: Path) -> None:
        """Chunk baselines live in the chunk cache manifests — no live path
        writes the database's chunk rows, so counting those would always
        print zero. status counts chunks from the manifests instead, and
        the per-file view joins them by resolved path.
        """
        self._write_config(_fake_home)
        self._seed_store(_fake_home)

        import asyncio

        from securesync.domain.chunk import (
            ChunkAlgorithm,
            ChunkCollection,
            ChunkHash,
            ChunkMetadata,
        )
        from securesync.infrastructure.chunking.file_chunk_repository import (
            FileChunkRepository,
        )

        collection = ChunkCollection(
            source_path=(_fake_home / "sync" / "report.md").resolve(),
            chunk_size=65536,
            total_size=3 * 65536,
            chunks=tuple(
                ChunkMetadata(
                    chunk_id=f"report-{i}",
                    index=i,
                    size=65536,
                    offset=i * 65536,
                    chunk_hash=ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest="ab" * 32),
                )
                for i in range(3)
            ),
        )

        async def build() -> None:
            repo = FileChunkRepository(_fake_home / "storage" / "chunks")
            await asyncio.to_thread(repo.save, collection)

        asyncio.run(build())

        result = runner.invoke(app, ["status", "-c", "config.yaml", "--files"])

        assert result.exit_code == 0
        assert "chunk baselines: 1 file(s), 3 chunks (from the chunk cache)" in result.stdout
        assert "report.md" in result.stdout and "chunks=3 (192.0 KiB)" in result.stdout
        # notes.txt has no manifest — say so instead of a silent zero.
        assert "notes.txt" in result.stdout and "no baseline manifest" in result.stdout

    def test_unreadable_manifests_do_not_hide_valid_baselines(self, _fake_home: Path) -> None:
        """status is a read-only report: a corrupt manifest is skipped, not fatal."""
        self._write_config(_fake_home)
        self._seed_store(_fake_home)

        from securesync.domain.chunk import ChunkCollection, ChunkMetadata
        from securesync.infrastructure.chunking.file_chunk_repository import (
            FileChunkRepository,
        )

        chunk_dir = _fake_home / "storage" / "chunks"
        FileChunkRepository(chunk_dir).save(
            ChunkCollection(
                source_path=(_fake_home / "sync" / "report.md").resolve(),
                chunk_size=4,
                total_size=4,
                chunks=(ChunkMetadata(chunk_id="report-0", index=0, size=4, offset=0),),
            )
        )
        (chunk_dir / "nan.json").write_bytes(
            b'{"source_path": "x", "chunks": [], "total_size": NaN}'
        )
        (chunk_dir / "deep.json").write_bytes(b"[" * 100_000)
        (chunk_dir / "list.json").write_bytes(b"[]")

        result = runner.invoke(app, ["status", "-c", "config.yaml", "--files"])

        assert result.exit_code == 0
        assert "chunk baselines: 1 file(s), 1 chunks (from the chunk cache)" in result.stdout

    def test_without_files_flag_omits_the_per_file_table(self, _fake_home: Path) -> None:
        self._write_config(_fake_home)
        self._seed_store(_fake_home)

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "Per-file" not in result.stdout

    def test_shows_network_configuration(self, _fake_home: Path) -> None:
        self._write_config(
            _fake_home,
            network={
                "discovery_enabled": False,
                "compression_enabled": False,
                "bandwidth_limit_mib_s": 2.5,
            },
        )

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "discovery: disabled" in result.stdout
        assert "wire compression: disabled" in result.stdout
        assert "bandwidth limit: 2.5 MiB/s per direction" in result.stdout

    def test_default_network_shows_line_speed(self, _fake_home: Path) -> None:
        self._write_config(_fake_home)

        result = runner.invoke(app, ["status", "-c", "config.yaml"])

        assert result.exit_code == 0
        assert "discovery: enabled" in result.stdout
        assert "bandwidth limit: none (line speed)" in result.stdout


@pytest.mark.parametrize("safe", [True, False])
def test_check_storage_does_not_initialize_device(tmp_path: Path, safe: bool) -> None:
    sync = tmp_path / "sync"
    state = tmp_path / "state" if safe else sync
    config = tmp_path / "custom.yaml"
    config.write_text(
        yaml.safe_dump(
            {"storage": {"sync_directory": str(sync), "database_path": str(state / "db")}}
        )
    )
    result = runner.invoke(app, ["check-storage", "-c", str(config)])
    assert result.exit_code == (0 if safe else 1)
    assert list(tmp_path.iterdir()) == [config]


class TestVerifyCommand:
    @staticmethod
    def config(tmp_path: Path) -> tuple[Path, Path]:
        shared = tmp_path / "shared"
        shared.mkdir()
        db = tmp_path / "state" / "metadata.db"
        (tmp_path / "config.yaml").write_text(
            yaml.safe_dump(
                {
                    "storage": {
                        "sync_directory": str(shared),
                        "database_path": str(db),
                        "chunk_repository_path": str(tmp_path / "cache"),
                    }
                }
            )
        )
        return shared, db

    def test_batch_json_checks_every_path_without_opening_a_database(self, tmp_path: Path) -> None:
        from securesync.domain.chunk import ChunkCollection
        from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository

        shared, db = self.config(tmp_path)
        empty = shared / "empty"
        empty.touch()
        FileChunkRepository(tmp_path / "cache").save(ChunkCollection(empty, 4, 0, ()))
        result = runner.invoke(app, ["verify", "unknown", "empty", "--json"])
        assert result.exit_code == 1
        payload = json.loads(result.stdout)
        assert (payload["schema_version"], payload["total"], payload["verified"]) == (1, 2, 1)
        assert [r["status"] for r in payload["results"]] == ["untracked", "verified"]
        result = runner.invoke(app, ["verify", "empty"])
        assert result.exit_code == 0 and "1/1 verified" in result.stdout
        assert not db.parent.exists()

    def test_all_reads_only_live_paths_and_does_not_create_a_missing_db(
        self, tmp_path: Path
    ) -> None:
        import sqlite3
        from contextlib import closing

        _, db = self.config(tmp_path)
        result = runner.invoke(app, ["verify", "--all", "--json"])
        assert result.exit_code == 2 and not db.exists()
        db.parent.mkdir()
        with closing(sqlite3.connect(db)) as conn:
            conn.execute("CREATE TABLE files(file_path TEXT PRIMARY KEY, is_deleted INTEGER)")
            conn.executemany("INSERT INTO files VALUES (?,?)", [("z", 0), ("gone", 1), ("a", 0)])
            conn.commit()
        before = db.read_bytes(), db.stat().st_mtime_ns
        result = runner.invoke(app, ["verify", "--all", "--json"])
        assert result.exit_code == 1
        assert [r["path"] for r in json.loads(result.stdout)["results"]] == ["a", "z"]
        assert (db.read_bytes(), db.stat().st_mtime_ns) == before
        assert not (tmp_path / "cache").exists()

    @pytest.mark.parametrize("arguments", [[], ["--all", "file"]])
    def test_requires_exactly_one_selection_mode(self, tmp_path: Path, arguments) -> None:
        self.config(tmp_path)
        result = runner.invoke(app, ["verify", *arguments])
        assert result.exit_code == 2
        assert "Specify paths or --all" in result.output


@pytest.mark.parametrize("valid", [True, False])
def test_check_config_is_strict_read_only_and_does_not_print_values(tmp_path: Path, valid: bool):
    config = tmp_path / "settings.yaml"
    storage = {
        "sync_directory": str(tmp_path / "shared"),
        "database_path": str(tmp_path / "state/db"),
    }
    network = {} if valid else {"compresion_enabled": "sensitive-test-value"}
    config.write_text(yaml.safe_dump({"storage": storage, "network": network}))
    result = runner.invoke(app, ["check-config", "--json", "-c", str(config)])
    assert result.exit_code == (0 if valid else 2)
    report = json.loads(result.stdout)
    assert report["valid"] is valid and report["schema_version"] == 1
    if not valid:
        assert "network.compresion_enabled" in report["error"]
    assert "sensitive-test-value" not in result.output
    assert list(tmp_path.iterdir()) == [config]
