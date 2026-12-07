"""Command-line interface for SecureSync.

Provides ``securesync <command>`` entry points for managing configuration,
viewing peer status, and moving files. Built on Typer (type-hint driven,
Click-compatible).

Usage:
    securesync config                    # Show current configuration
    securesync status [--files]          # This device's sync state
    securesync verify FILES [--json]     # Compare local files with their recorded hashes
    securesync peers                     # List trusted peers
    securesync sync FILES --peer H:P     # Push files to a peer now
    securesync pull FILES --peer H:P     # Fetch files from a peer now
    securesync daemon [--config PATH]    # Continuous discovery + syncing
    securesync init [--storage-dir DIR]  # Generate a new identity
    securesync trust <device>            # Reset trust for a peer device
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

import structlog
import typer
import yaml

app = typer.Typer(help="SecureSync — encrypted peer-to-peer file synchronization")

logger = structlog.get_logger(__name__)


def _load_config() -> dict[str, Any]:
    """Load the user's YAML config, returning an empty dict if missing."""
    config_paths = [
        Path.home() / ".securesync" / "config.yaml",
        Path.cwd() / "config.yaml",
    ]
    for path in config_paths:
        if path.exists():
            with open(path) as f:
                return yaml.safe_load(f) or {}
    return {}


@app.command()
def config(
    show_keys: bool = typer.Option(False, "--show-keys", help="Show secret key paths in config"),
) -> None:
    """Display the current configuration."""
    cfg = _load_config()
    if not cfg:
        typer.echo("No config file found. Run 'securesync init' to get started.")
        raise typer.Exit(1)

    # Redact sensitive fields by default
    redacted = dict(cfg)
    if not show_keys and "device_id" in redacted:
        redacted["device_id"] = redacted["device_id"][:4] + "..."

    typer.echo(json.dumps(redacted, indent=2, default=str))


@app.command("check-config")
def check_config(
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
    as_json: bool = typer.Option(False, "--json", help="Emit a machine-readable validation result"),
) -> None:
    """Validate settings, unknown keys and storage layout without starting services."""
    from securesync.infrastructure.config.yaml_config_loader import (
        ConfigurationError,
        YamlConfigLoader,
    )

    error: str | None = None
    try:
        YamlConfigLoader.load_for_sync(config_path, strict=True)
    except ConfigurationError as exc:
        error = str(exc)
    except (OSError, UnicodeError, RuntimeError, ValueError):
        error = "Configuration or storage paths could not be read"
    if as_json:
        typer.echo(json.dumps({"schema_version": 1, "valid": error is None, "error": error}))
    elif error is not None:
        typer.echo(f"Configuration invalid: {error}", err=True)
    else:
        typer.echo("Configuration valid.")
    if error is not None:
        raise typer.Exit(2)


@app.command("check-storage")
def check_storage(
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
) -> None:
    """Check sync/state separation without writing files or connecting to peers."""
    from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader

    try:
        YamlConfigLoader.load_for_sync(config_path)
    except (OSError, ValueError, TypeError) as exc:
        typer.echo(f"Storage check failed: {exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo("Storage layout OK: private state and chunk cache are outside the shared tree.")


@app.command()
def verify(
    paths: Annotated[
        list[str] | None, typer.Argument(help="Paths relative to the sync root")
    ] = None,
    all_files: bool = typer.Option(False, "--all", help="Check every tracked non-deleted file"),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
    as_json: bool = typer.Option(False, "--json", help="Emit a versioned JSON report"),
) -> None:
    """Check local file integrity without changing files, baselines or peer state."""
    from contextlib import closing
    from dataclasses import asdict

    from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
    from securesync.infrastructure.chunking.verify_local_file import verify_local_file
    from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader

    try:
        storage = YamlConfigLoader.load_for_sync(config_path).storage
    except (OSError, ValueError, TypeError, RuntimeError):
        typer.echo("Cannot verify: configuration is unreadable or invalid.", err=True)
        raise typer.Exit(2) from None
    if bool(paths) == all_files:
        typer.echo("Specify paths or --all, not both.", err=True)
        raise typer.Exit(2)
    if all_files:
        try:
            with closing(_open_read_only(Path(storage.database_path))) as db:
                paths = [
                    row[0]
                    for row in db.execute(
                        "SELECT file_path FROM files WHERE is_deleted = 0 ORDER BY file_path"
                    )
                ]
        except sqlite3.Error:
            typer.echo(
                "Cannot verify --all: tracked-file index is missing or unreadable.", err=True
            )
            raise typer.Exit(2) from None
    assert paths is not None
    root = Path(storage.sync_directory)
    repository = FileChunkRepository(Path(storage.chunk_repository_path))
    results = [verify_local_file(root, name, repository) for name in paths]
    verified = sum(result.status == "verified" for result in results)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "schema_version": 1,
                    "total": len(results),
                    "verified": verified,
                    "results": [asdict(result) for result in results],
                },
                ensure_ascii=False,
            )
        )
    else:
        for result in results:
            chunk = f" (chunk {result.chunk_index})" if result.chunk_index is not None else ""
            quoted = json.dumps(result.path, ensure_ascii=False)
            typer.echo(f"{result.status}: {quoted} — {result.detail}{chunk}")
        typer.echo(f"{verified}/{len(results)} verified")
    if verified != len(results):
        raise typer.Exit(1)


@app.command()
def peers(
    config_path: str | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Config whose storage directory holds the trust store",
    ),
) -> None:
    """List trusted peers (from trusted_peers.json, no connectivity check)."""
    # Reads the same trust store the daemon and `sync --peer` maintain:
    # next to the configured database, exactly where TOFU pinning puts
    # it. Without a config, the historic home-directory location is the
    # fallback, matching `init`'s default storage dir. It cannot show
    # which peers are online right now — discovery state lives inside
    # the running daemon process — so this is a trust listing, not a
    # liveness check.
    try:
        trust_file = _trust_store_path(Path(config_path) if config_path is not None else None)
    except (OSError, ValueError, TypeError) as exc:
        typer.echo(f"Could not locate trust store: {exc}", err=True)
        raise typer.Exit(1) from None
    if not trust_file.exists():
        typer.echo(f"No trust store at {trust_file}.")
        typer.echo("Trust is pinned automatically on the first successful")
        typer.echo("sync with a peer (trust-on-first-use).")
        raise typer.Exit(0)

    peers = json.loads(trust_file.read_text())
    if not peers:
        typer.echo(f"{trust_file} exists but lists no peers yet.")
        return

    typer.echo(f"Trusted peers (from {trust_file}, no connectivity check):")
    for device_id, key_hex in peers.items():
        typer.echo(f"  {device_id}: {key_hex[:8]}...")


def _trust_store_path(config_path: Path | None) -> Path:
    """An explicit config is authoritative; auto-discover only when omitted."""
    from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader

    home = Path.home() / ".securesync"
    if config_path is None:
        candidates = (home / "config.yaml", Path.cwd() / "config.yaml")
        config_path = next((path for path in candidates if path.exists()), None)
    if config_path is None:
        return home / "trusted_peers.json"
    config = YamlConfigLoader.load(str(config_path))
    return Path(config.storage.database_path).resolve().parent / "trusted_peers.json"


@app.command()
def sync(
    paths: list[str] = typer.Argument(  # noqa: B008
        ..., help="Files to push; must live inside your sync directory"
    ),
    peer: str | None = typer.Option(
        None,
        "--peer",
        help="Where to push, as HOST:PORT (the peer's network.port)",
    ),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
) -> None:
    """Push files to a peer right now, without the daemon running.

    The first sync with a new peer pins its identity into the shared
    trust store (trust-on-first-use); every sync after that checks the
    pinned key. Continuous, discovery-driven syncing is the daemon's
    job — this is the explicit, when-you-say-so path.
    """
    _run_explicit(paths, peer, config_path, "push")


@app.command()
def pull(
    paths: list[str] = typer.Argument(  # noqa: B008
        ..., help="Files to pull; must live inside your sync directory"
    ),
    peer: str | None = typer.Option(
        None,
        "--peer",
        help="Where to pull from, as HOST:PORT (the peer's network.port)",
    ),
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
) -> None:
    """Fetch files from a peer right now, without the daemon running."""
    _run_explicit(paths, peer, config_path, "pull")


@app.command()
def init(
    storage_dir: str = typer.Option(
        "~/.securesync", "--storage-dir", help="Directory to store config and identity"
    ),
) -> None:
    """Generate a new device identity and default config."""
    from securesync.domain.identity import IdentityKeyPair
    from securesync.infrastructure.crypto.ed25519_identity_provider import Ed25519IdentityProvider

    resolved = Path(storage_dir).expanduser()
    resolved.mkdir(parents=True, exist_ok=True)

    identity_provider = Ed25519IdentityProvider(resolved)
    keypair: IdentityKeyPair = identity_provider.load_or_create()

    config = {
        "device_id": keypair.default_device_id,
        "profile": "production",
        "storage": {
            "sync_directory": str(resolved / "sync"),
            "database_path": str(resolved / "metadata.db"),
            "chunk_repository_path": str(resolved / "chunks"),
            "chunk_size": 4194304,
        },
        "network": {
            "port": 8080,
            "transfer_port": 8082,
            "manifest_port": 8083,
            "discovery_enabled": True,
            "mDNS_service_type": "_securesync._tcp.local.",
        },
        "log_level": "INFO",
    }

    config_path = resolved / "config.yaml"
    try:
        with config_path.open("x", encoding="utf-8") as stream:
            yaml.safe_dump(config, stream, default_flow_style=False)
    except FileExistsError:
        typer.echo(f"Existing config preserved: {config_path}")
    else:
        typer.echo(f"Config written to: {config_path}")

    typer.echo(f"Device identity: {resolved / 'identity.private'}")
    typer.echo(f"Fingerprint: {keypair.public_key.hex()[:16]}")


def _run_explicit(
    paths: list[str], peer: str | None, config_path: str, direction: Literal["push", "pull"]
) -> None:
    """Shared body of `sync --peer` and `pull --peer`.

    Keeps structlog chatter off stdout so the per-file result lines
    stay the only thing a script sees there. The previous structlog
    configuration is restored afterwards — this process may be a test
    suite that configured logging its own way.
    """
    if peer is None:
        # Typer's own "missing option" output is a usage box that never
        # names the flag, which is unhelpful for the one option this
        # command cannot run without.
        command = "sync" if direction == "push" else "pull"
        role = "destination" if direction == "push" else "source"
        typer.echo(
            f"{command} needs a {role}: add --peer HOST:PORT"
            " (the peer's network.port from its config.yaml)",
            err=True,
        )
        raise typer.Exit(2)

    previous = structlog.get_config()
    structlog.configure(logger_factory=structlog.PrintLoggerFactory(file=sys.stderr))
    try:
        _run_explicit_with_logging(paths, peer, config_path, direction)
    finally:
        structlog.configure(**previous)


def _run_explicit_with_logging(
    paths: list[str], peer: str, config_path: str, direction: Literal["push", "pull"]
) -> None:
    """Parse `--peer`, run the one-shot sync, and print per-file outcomes."""
    from securesync.explicit_sync import ExplicitSyncError, run_sync

    host, _, port_str = peer.rpartition(":")
    if not host or not port_str.isdigit():
        typer.echo("--peer must be HOST:PORT, for example --peer 192.168.1.20:22000", err=True)
        raise typer.Exit(2)

    try:
        outcomes = run_sync(config_path, list(paths), host, int(port_str), direction=direction)
    except ExplicitSyncError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(1) from None

    verb = "pushed to" if direction == "push" else "pulled from"
    failed = False
    for outcome in outcomes:
        if outcome.error is not None:
            failed = True
            typer.echo(f"  {outcome.relative_path}: failed ({outcome.error})", err=True)
        else:
            typer.echo(
                f"  {outcome.relative_path}: {verb} peer"
                f" ({outcome.transferred_count} chunk(s) transferred)"
            )
    if failed:
        raise typer.Exit(1)


@app.command()
def trust(
    device_id: str = typer.Argument(..., help="Device ID to reset trust for"),
    storage_dir: str = typer.Option(
        "~/.securesync", "--storage-dir", help="Directory containing config and identity"
    ),
) -> None:
    """Reset trust for a previously-seen peer device."""
    import json as _json

    resolved = Path(storage_dir).expanduser()
    trust_file = resolved / "trusted_peers.json"

    if not trust_file.exists():
        typer.echo("No trusted peers file found.")
        raise typer.Exit(1)

    peers = _json.loads(trust_file.read_text())
    if device_id not in peers:
        typer.echo(f"Device {device_id!r} is not in the trust store.")
        raise typer.Exit(1)

    del peers[device_id]
    trust_file.write_text(_json.dumps(peers, indent=2, sort_keys=True))
    typer.echo(f"Trust reset for device: {device_id}")


def _human_size(n_bytes: int) -> str:
    """Format a byte count as a short human string (KiB/MiB/GiB)."""
    size = float(n_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def _directory_stats(path: Path) -> tuple[int, int] | None:
    """Count files and total bytes under ``path``; ``None`` when missing."""
    if not path.is_dir():
        return None
    files = 0
    total = 0
    for entry in path.rglob("*"):
        if entry.is_file():
            files += 1
            total += entry.stat().st_size
    return files, total


def _open_read_only(db_path: Path) -> sqlite3.Connection:
    """Open the metadata database in read-only URI mode, cross-platform."""
    # resolve().as_uri() percent-encodes the path (Windows drive letters,
    # spaces, backslashes), which plain string interpolation does not.
    return sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)


def _store_stats(db_path: Path) -> dict[str, Any] | None:
    """Read the metadata store read-only; ``None`` when it does not exist yet.

    Opens the SQLite file in ``mode=ro`` so a running daemon's writes
    are never disturbed (and a missing database is an error the caller
    reports instead of one this command creates).
    """
    if not db_path.exists():
        return None

    connection = _open_read_only(db_path)
    try:
        # Schema varies with how this device has been used: the
        # tombstone_acks table is created by the daemon bootstrap (ADR-0030
        # wiring), not by the metadata repository the CLI push path uses, so
        # a device that has only ever pushed holds a store without it.
        # status is read-only — it adapts to the schema it finds instead of
        # requiring one or creating anything.
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        total, deleted = (0, 0)
        if "files" in tables:
            total, deleted = connection.execute(
                "SELECT COUNT(*), SUM(is_deleted) FROM files"
            ).fetchone()
        deleted = deleted or 0
        acks = (0, None, None)
        if "tombstone_acks" in tables:
            acks = connection.execute(
                "SELECT COUNT(*), MIN(acked_at), MAX(acked_at) FROM tombstone_acks"
            ).fetchone()
        return {
            "files_total": total,
            "files_deleted": deleted,
            "acks_total": acks[0],
            "acks_oldest": acks[1],
            "acks_newest": acks[2],
        }
    finally:
        connection.close()


def _per_file_rows(db_path: Path) -> list[tuple[str, str, bool]]:
    """Every tracked file: (path, version vector JSON, tombstoned).

    An empty list when the store predates the files table entirely — the
    same read-only schema tolerance as ``_store_stats``. Chunk counts are
    not read from the database: no live path writes chunk rows there, so
    the numbers would always be zero (see ``_manifest_baselines``).
    """
    connection = _open_read_only(db_path)
    try:
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if "files" not in tables:
            return []
        cursor = connection.execute(
            "SELECT f.file_path, f.version_vector, f.is_deleted "
            "FROM files f ORDER BY f.file_path"
        )
        return [(path, vector, bool(deleted)) for path, vector, deleted in cursor.fetchall()]
    finally:
        connection.close()


def _manifest_baselines(chunk_dir: Path) -> dict[str, tuple[int, int]]:
    """Map a resolved source path to ``(chunk count, total bytes)``.

    The chunk cache is where both sides actually keep chunk baselines —
    one JSON manifest per file, keyed by a digest of the resolved path
    (see ``FileChunkRepository``). The push path records the sender's
    baseline there, and the receiving daemon re-records the completed
    file's baseline from the bytes on disk; the metadata database's chunk
    rows are not written by any live path. Corrupt or unreadable manifests
    are skipped rather than failing a read-only report.
    """
    baselines: dict[str, tuple[int, int]] = {}
    if not chunk_dir.is_dir():
        return baselines
    from securesync.infrastructure.chunking.file_chunk_repository import decode_manifest

    for manifest_path in chunk_dir.glob("*.json"):
        try:
            payload = decode_manifest(manifest_path.read_bytes())
            source = str(payload["source_path"])
            chunks = payload["chunks"]
            baselines[source] = (len(chunks), int(payload.get("total_size", 0)))
        except (OSError, KeyError, TypeError, ValueError):
            continue
    return baselines


def _days_ago(iso_timestamp: str, now: Any) -> str:
    """Render an ISO timestamp as a coarse age string."""
    from datetime import datetime

    try:
        then = datetime.fromisoformat(iso_timestamp)
    except ValueError:
        return "?"
    days = (now - then).total_seconds() / 86400
    if days < 1:
        return f"{days * 24:.1f} h ago"
    return f"{days:.1f} days ago"


@app.command()
def status(
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
    show_files: bool = typer.Option(
        False, "--files", help="List every tracked file with its chunk count and state"
    ),
) -> None:
    """Show this device's sync state: files, tombstones, storage, trusted peers.

    Everything here is read from disk (the metadata database, the chunk
    cache, the trust store) — nothing is sent over the network, and a
    running daemon's writes are never disturbed. Which peers are
    online *right now* lives inside the daemon process and is
    deliberately not shown; the daemon logs peer sessions as they
    happen. Relative paths in the config resolve against the current
    directory, exactly as they do for the daemon.
    """
    config_file = Path(config_path)
    if not config_file.exists():
        typer.echo(f"No config file at {config_path}. Run 'securesync init' to get started.")
        raise typer.Exit(1)

    from datetime import UTC, datetime

    cfg = yaml.safe_load(config_file.read_text()) or {}
    storage = cfg.get("storage", {})
    network = cfg.get("network", {})
    device_id = cfg.get("device_id")
    sync_dir = Path(storage.get("sync_directory", "."))
    db_path = Path(storage.get("database_path", "metadata.db"))
    chunk_dir = Path(storage.get("chunk_repository_path", db_path.resolve().parent / "chunks"))

    typer.echo(f"SecureSync status (config: {config_path})")
    typer.echo(f"  device_id: {device_id if device_id else '(derived from device identity)'}")
    typer.echo(f"  sync directory: {sync_dir}")

    # Files
    stats = _store_stats(db_path)
    if stats is None:
        typer.echo(f"\nMetadata store: not found at {db_path}.")
        typer.echo("The daemon creates it on first run — start one, or run 'securesync init'.")
    else:
        live = stats["files_total"] - stats["files_deleted"]
        typer.echo("\nFiles")
        typer.echo(
            f"  tracked: {stats['files_total']} "
            f"({live} live, {stats['files_deleted']} tombstoned)"
        )
        baselines = _manifest_baselines(chunk_dir)
        baseline_chunks = sum(count for count, _ in baselines.values())
        typer.echo(
            f"  chunk baselines: {len(baselines)} file(s), "
            f"{baseline_chunks} chunks (from the chunk cache)"
        )

        if stats["acks_total"]:
            now = datetime.now(UTC)
            typer.echo("\nTombstone acknowledgements (ADR-0030)")
            typer.echo(
                f"  recorded: {stats['acks_total']}; "
                f"oldest {_days_ago(stats['acks_oldest'], now)}, "
                f"newest {_days_ago(stats['acks_newest'], now)}"
            )

        if show_files:
            rows = _per_file_rows(db_path)
            if rows:
                typer.echo("\nPer-file")
                shown = rows[:50]
                sync_root = sync_dir.resolve()
                for path, vector, deleted in shown:
                    state = "tombstoned" if deleted else "live"
                    baseline = baselines.get(str(sync_root / path))
                    if baseline is None:
                        chunk_note = "no baseline manifest"
                    else:
                        chunk_note = f"chunks={baseline[0]} ({_human_size(baseline[1])})"
                    typer.echo(f"  {path}  {chunk_note}  vector={vector}  {state}")
                if len(rows) > len(shown):
                    typer.echo(f"  ... and {len(rows) - len(shown)} more")

    # Storage
    typer.echo("\nStorage")
    db_size = _human_size(db_path.stat().st_size) if db_path.exists() else "missing"
    typer.echo(f"  metadata db: {db_path} ({db_size})")
    chunk_stats = _directory_stats(chunk_dir)
    if chunk_stats is not None:
        typer.echo(
            f"  chunk cache: {chunk_dir} ({chunk_stats[0]} files, {_human_size(chunk_stats[1])})"
        )
    else:
        typer.echo(f"  chunk cache: {chunk_dir} (not created yet)")
    sync_stats = _directory_stats(sync_dir)
    if sync_stats is not None:
        typer.echo(f"  sync dir: {sync_dir} ({sync_stats[0]} files, {_human_size(sync_stats[1])})")
    else:
        typer.echo(f"  sync dir: {sync_dir} (not created yet)")

    # Parked partial transfers (ADR-0032): pushes that were interrupted
    # and will resume from what this device already holds.
    from securesync.infrastructure.chunking.partial_transfer_registry import (
        PartialTransferRegistry,
    )

    registry = PartialTransferRegistry(db_path.parent / "partial_transfers.json")
    parked = registry.snapshot()
    if parked:
        typer.echo("\nResumable transfers (ADR-0032)")
        typer.echo(f"  parked: {len(parked)}")
        for relative_path, record in list(parked.items())[:20]:
            typer.echo(
                f"  {relative_path}  chunks={len(record.indices)}  "
                f"held={_human_size(record.partial_size)}  fingerprint={record.fingerprint[:8]}…"
            )
        if len(parked) > 20:
            typer.echo(f"  ... and {len(parked) - 20} more")
    else:
        typer.echo("\nResumable transfers: none parked")

    # Network configuration that shaped the last transfer decisions.
    typer.echo("\nNetwork (from config)")
    typer.echo(
        f"  discovery: {'enabled' if network.get('discovery_enabled', True) else 'disabled'}"
    )
    compression = network.get("compression_enabled", True)
    typer.echo(f"  wire compression: {'enabled' if compression else 'disabled'}")
    limit = network.get("bandwidth_limit_mib_s", 0.0)
    typer.echo(
        f"  bandwidth limit: {limit} MiB/s per direction"
        if limit
        else "  bandwidth limit: none (line speed)"
    )

    # Trusted peers — the same store the daemon and `sync --peer` write:
    # next to the configured database (ADR-0019's TOFU pin), not a
    # home-directory default. Resolved the way `bootstrap` resolves it.
    trust_file = db_path.resolve().parent / "trusted_peers.json"
    if trust_file.exists():
        peers = json.loads(trust_file.read_text())
        typer.echo(f"\nTrusted peers: {len(peers)}")
        for device in sorted(peers):
            typer.echo(f"  {device}")
        typer.echo("  (trust store only — online state lives in the running daemon)")
    else:
        typer.echo("\nTrusted peers: 0 (first successful sync pins a peer automatically)")


@app.command()
def daemon(
    config_path: str = typer.Option("config.yaml", "--config", "-c", help="Path to config file"),
) -> None:
    """Start the SecureSync synchronization daemon."""
    from securesync.main import bootstrap

    try:
        asyncio.run(bootstrap(config_path))
    except KeyboardInterrupt:
        typer.echo("\nShutting down...")
    except Exception as e:
        logger.error("daemon_failed", error=str(e))
        typer.echo(f"Error: {e}", err=True)
        sys.exit(1)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(None, "--version", "-V", help="Show version and exit"),
) -> None:
    """SecureSync — encrypted peer-to-peer file synchronization."""
    if version:
        from importlib.metadata import version as get_version

        try:
            v = get_version("securesync")
            typer.echo(f"securesync {v}")
        except Exception:
            typer.echo("securesync (version unknown)")
        raise typer.Exit()

    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        typer.echo("Run 'securesync <command> --help' for command-specific help.")
