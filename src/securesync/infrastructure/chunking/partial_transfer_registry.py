"""Persistence for parked partial transfers (ADR-0032).

When a push is interrupted — a dropped connection, a daemon restart,
a peer reboot — the push receiver
(:class:`~securesync.application.use_cases.receive_pushed_files.ReceivePushedFilesUseCase`)
keeps the half-assembled temporary file and the bookkeeping that
describes it, so the sender's next attempt can continue the transfer
instead of restarting it. That bookkeeping has to survive the restart
that often *caused* the interruption, so it lives here: one small JSON
file under the storage directory, rewritten atomically (temporary
file + :func:`os.replace`) on every accepted chunk.

The registry is deliberately dumb storage: it validates nothing about
the *semantics* of a record (the receiver re-resolves every path and
re-checks every file size when restoring) and everything about the
*mechanics* — atomic writes, corrupt-file recovery, retention
sweeping. A record is server-local state derived from peer-supplied
data that was already validated when it was accepted; nothing in this
file is ever sent back verbatim except the fingerprint and indices,
which the manifest exchange serves to the file's own sender so it can
skip chunks the receiver already holds (ADR-0032).
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import structlog

from securesync.domain.transfer import ParkedPartial

logger = structlog.get_logger(__name__)

#: Bump when the record shape changes incompatibly; older files with a
#: different version are discarded rather than misread.
_RECORD_VERSION = 1


class PartialTransferRegistry:
    """Stores and sweeps parked partial transfers in one JSON file.

    One instance per device. Holds the live dict in memory (loaded
    once at construction) and mirrors every mutation to disk
    immediately — a parked record that exists only in memory would
    lose to exactly the crash it exists to survive.
    """

    def __init__(
        self,
        path: Path,
        retention_days: float = 7.0,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Open (and load) the registry file.

        A missing file starts an empty registry. A corrupt or
        unreadable one is discarded — renamed aside so the evidence
        survives for debugging — and the registry starts empty: the
        worst case is a transfer that restarts instead of resumes.

        Args:
            path: Where the registry file lives (inside the storage
                directory, alongside the metadata database and chunk
                cache).
            retention_days: How long a parked record may sit without
                progress before :meth:`expired` reports it. ``0`` or
                less expires everything immediately — deployments that
                want the feature off simply don't wire the registry.
            clock: Wall-clock source, injectable so tests can age
                records deterministically instead of sleeping.
        """
        self._path = path
        self._retention_seconds = retention_days * 86400
        self._clock = clock
        self._partials: dict[str, ParkedPartial] = {}
        self._load()

    def get(self, relative_path: str) -> ParkedPartial | None:
        """The parked record for `relative_path`, or ``None``."""
        return self._partials.get(relative_path)

    def snapshot(self) -> dict[str, ParkedPartial]:
        """Every parked record, keyed by relative path.

        The restore path iterates this; the mapping is a copy, so
        callers can't mutate the registry's live state by accident.
        """
        return dict(self._partials)

    def record(self, partial: ParkedPartial) -> None:
        """Upsert a record and write the file through.

        The record's ``updated_at`` is stamped by the registry's own
        clock, so a caller cannot accidentally park a transfer in the
        past (or the future) and skew the retention sweep.

        Persistence failures are logged and swallowed: a registry
        that cannot write degrades this transfer to non-resumable,
        and must never break the receive loop that calls it.
        """
        self._partials[partial.relative_path] = replace(partial, updated_at=self._clock())
        self._flush()

    def clear(self, relative_path: str) -> None:
        """Drop a record (the transfer finalized or was discarded)."""
        if self._partials.pop(relative_path, None) is not None:
            self._flush()

    def expired(self) -> list[ParkedPartial]:
        """Records with no progress within the retention window.

        Reporting does not remove them — the caller discards the
        partial file it knows how to discard, then calls :meth:`clear`.
        """
        now = self._clock()
        return [
            partial
            for partial in self._partials.values()
            if now - partial.updated_at > self._retention_seconds
        ]

    def _load(self) -> None:
        """Load the registry file, discarding it unread on any error."""
        try:
            raw = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        except OSError as exc:
            logger.warning("partial_registry_unreadable", path=str(self._path), error=str(exc))
            return
        try:
            document = json.loads(raw)
            if not isinstance(document, dict) or document.get("version") != _RECORD_VERSION:
                raise ValueError("unsupported registry version")
            entries = document["partials"]
            if not isinstance(entries, dict):
                raise ValueError("partials must be an object")
            partials: dict[str, ParkedPartial] = {}
            for relative_path, entry in entries.items():
                partials[relative_path] = ParkedPartial(
                    relative_path=relative_path,
                    fingerprint=str(entry["fingerprint"]),
                    partial_path=str(entry["partial_path"]),
                    partial_size=int(entry["partial_size"]),
                    indices=tuple(int(index) for index in entry["indices"]),
                    version_counters=(
                        {str(k): int(v) for k, v in entry["version_counters"].items()}
                        if entry.get("version_counters") is not None
                        else None
                    ),
                    dest_mtime_ns=(
                        int(entry["dest_mtime_ns"])
                        if entry.get("dest_mtime_ns") is not None
                        else None
                    ),
                    dest_size=(
                        int(entry["dest_size"]) if entry.get("dest_size") is not None else None
                    ),
                    updated_at=float(entry["updated_at"]),
                    # ADR-0034: records written before the layout
                    # announcement carry no flag and mean legacy
                    # seed-and-overwrite assembly.
                    layout_assembled=bool(entry.get("layout_assembled", False)),
                )
        except (KeyError, TypeError, ValueError) as exc:
            logger.warning(
                "partial_registry_corrupt",
                path=str(self._path),
                error=str(exc),
                error_type=type(exc).__name__,
            )
            self._quarantine()
            return
        self._partials = partials
        if partials:
            logger.info("partial_registry_loaded", parked=len(partials), path=str(self._path))

    def _quarantine(self) -> None:
        """Move an unreadable registry file aside, best-effort."""
        try:
            os.replace(self._path, self._path.with_suffix(".json.corrupt"))
        except OSError as exc:  # pragma: no cover - defensive
            logger.warning("partial_registry_quarantine_failed", error=str(exc))

    def _flush(self) -> None:
        """Rewrite the registry file atomically, best-effort."""
        document = {
            "version": _RECORD_VERSION,
            "partials": {
                relative_path: {
                    "fingerprint": partial.fingerprint,
                    "partial_path": partial.partial_path,
                    "partial_size": partial.partial_size,
                    "indices": list(partial.indices),
                    "version_counters": partial.version_counters,
                    "dest_mtime_ns": partial.dest_mtime_ns,
                    "dest_size": partial.dest_size,
                    "updated_at": partial.updated_at,
                    "layout_assembled": partial.layout_assembled,
                }
                for relative_path, partial in self._partials.items()
            },
        }
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            handle, temp_name = tempfile.mkstemp(
                prefix=f".{self._path.name}.", suffix=".tmp", dir=self._path.parent
            )
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                json.dump(document, file)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_name, self._path)
        except OSError as exc:
            logger.warning("partial_registry_write_failed", path=str(self._path), error=str(exc))
