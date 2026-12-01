"""Command-line interface for SecureSync.

Provides ``securesync <command>`` entry points for managing configuration,
viewing peer status, and moving files. Built on Typer (type-hint driven,
Click-compatible).

Usage:
    securesync config                    # Show current configuration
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
import sys
from pathlib import Path
from typing import Any, Literal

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


@app.command()
def peers() -> None:
    """List trusted peers (from trusted_peers.json, no connectivity check)."""
    # Reads the same trust store the daemon and `sync --peer` maintain.
    # It cannot show which peers are online right now — discovery state
    # lives inside the running daemon process — so this is a trust
    # listing, not a liveness check.
    storage = Path.home() / ".securesync"
    trust_file = storage / "trusted_peers.json"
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
        "device_id": "auto",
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
    config_path.write_text(yaml.dump(config, default_flow_style=False))

    typer.echo(f"Identity generated and saved to: {resolved / 'identity.private'}")
    typer.echo(f"Config written to: {config_path}")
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
