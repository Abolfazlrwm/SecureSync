"""Unit tests for the parked-partial registry (ADR-0032).

The registry is the piece that makes resume survive the restart that
usually caused the interruption, so the tests pin its durability
guarantees: records round-trip through the file, a corrupt file costs
a restart — never a crash — and retention ages abandoned transfers
out deterministically.
"""

from __future__ import annotations

import json
from pathlib import Path

from securesync.domain.transfer import ParkedPartial
from securesync.infrastructure.chunking.partial_transfer_registry import PartialTransferRegistry

_FP_A = "aa" * 32
_FP_B = "bb" * 32


def _record(
    relative_path: str = "docs/report.md",
    *,
    fingerprint: str = _FP_A,
    indices: tuple[int, ...] = (0, 1, 2),
    partial_size: int = 4096,
    updated_at: float = 1000.0,
) -> ParkedPartial:
    return ParkedPartial(
        relative_path=relative_path,
        fingerprint=fingerprint,
        partial_path=f"/sync/.{relative_path}.part",
        partial_size=partial_size,
        indices=indices,
        version_counters={"device-a": 3},
        dest_mtime_ns=123_456_789,
        dest_size=1024,
        updated_at=updated_at,
    )


class TestRoundTrip:
    def test_recorded_partial_survives_a_reopen(self, tmp_path: Path) -> None:
        path = tmp_path / "partial_transfers.json"
        clock = iter(float(t) for t in [1000.0, 2000.0])  # record, reopen-read
        registry = PartialTransferRegistry(path, clock=lambda: next(clock))
        registry.record(_record())

        reopened = PartialTransferRegistry(path)

        parked = reopened.get("docs/report.md")
        assert parked is not None
        assert parked.fingerprint == _FP_A
        assert parked.partial_size == 4096
        assert parked.indices == (0, 1, 2)
        assert parked.version_counters == {"device-a": 3}
        assert parked.dest_mtime_ns == 123_456_789
        assert parked.dest_size == 1024
        assert parked.updated_at == 1000.0

    def test_record_persists_immediately(self, tmp_path: Path) -> None:
        """The write-through is the point: no flush step to forget."""
        path = tmp_path / "partial_transfers.json"
        registry = PartialTransferRegistry(path)
        registry.record(_record())
        # A second instance reads the same file — nothing was buffered.
        assert PartialTransferRegistry(path).get("docs/report.md") is not None

    def test_clear_removes_the_record_from_disk_too(self, tmp_path: Path) -> None:
        path = tmp_path / "partial_transfers.json"
        registry = PartialTransferRegistry(path)
        registry.record(_record())

        registry.clear("docs/report.md")

        assert PartialTransferRegistry(path).get("docs/report.md") is None

    def test_snapshot_is_a_copy(self, tmp_path: Path) -> None:
        registry = PartialTransferRegistry(tmp_path / "partial_transfers.json")
        registry.record(_record())
        registry.record(_record("other.txt", fingerprint=_FP_B))

        snapshot = registry.snapshot()
        snapshot.pop("docs/report.md")

        assert registry.get("docs/report.md") is not None


class TestRecovery:
    def test_missing_file_starts_empty(self, tmp_path: Path) -> None:
        registry = PartialTransferRegistry(tmp_path / "absent.json")

        assert registry.snapshot() == {}

    def test_corrupt_file_is_quarantined_and_discarded(self, tmp_path: Path) -> None:
        """A corrupt registry costs the resume, never the daemon."""
        path = tmp_path / "partial_transfers.json"
        path.write_text("{not json at all")

        registry = PartialTransferRegistry(path)

        assert registry.snapshot() == {}
        assert path.with_suffix(".json.corrupt").exists()

    def test_wrong_version_is_discarded(self, tmp_path: Path) -> None:
        path = tmp_path / "partial_transfers.json"
        path.write_text(json.dumps({"version": 999, "partials": {}}))

        assert PartialTransferRegistry(path).snapshot() == {}

    def test_malformed_entry_is_discarded_whole(self, tmp_path: Path) -> None:
        """One broken record must not poison the records around it."""
        path = tmp_path / "partial_transfers.json"
        good = _record()
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "partials": {
                        "docs/report.md": {
                            "fingerprint": good.fingerprint,
                            "partial_path": good.partial_path,
                            "partial_size": good.partial_size,
                            "indices": list(good.indices),
                            "version_counters": good.version_counters,
                            "dest_mtime_ns": good.dest_mtime_ns,
                            "dest_size": good.dest_size,
                            "updated_at": good.updated_at,
                        },
                        "broken.md": {"fingerprint": _FP_B},  # missing fields
                    },
                }
            )
        )

        registry = PartialTransferRegistry(path)

        assert registry.snapshot() == {}


class TestRetention:
    def test_expired_reports_records_older_than_retention(self, tmp_path: Path) -> None:
        """The sweep ages *clock time since the last chunk*, not the record's claim.

        The registry stamps ``updated_at`` itself, so the test drives
        the injectable clock: both records are parked a day past the
        retention window ago, then time jumps forward past one of them
        receiving another chunk.
        """
        week = 7 * 86400
        parked_at = 1_000_000.0
        # clock calls: two records, then one expiry check.
        values = iter([parked_at, parked_at, parked_at + week + 120])
        registry = PartialTransferRegistry(
            tmp_path / "partial_transfers.json", retention_days=7, clock=lambda: next(values)
        )
        registry.record(_record("fresh.txt"))
        registry.record(_record("stale.txt"))

        expired = [p.relative_path for p in registry.expired()]

        assert expired == ["fresh.txt", "stale.txt"]

    def test_recent_progress_defers_expiry(self, tmp_path: Path) -> None:
        week = 7 * 86400
        parked_at = 1_000_000.0
        values = iter([parked_at, parked_at + week + 120, parked_at + week + 120])
        registry = PartialTransferRegistry(
            tmp_path / "partial_transfers.json", retention_days=7, clock=lambda: next(values)
        )
        registry.record(_record("stale.txt"))
        # The peer's retry arrives just inside the window — parked_at
        # moves forward, so the same sweep no longer expires it.
        registry.record(_record("stale.txt"))

        assert registry.expired() == []

    def test_zero_retention_expires_everything(self, tmp_path: Path) -> None:
        values = iter([1_000_000.0, 1_000_001.0])
        registry = PartialTransferRegistry(
            tmp_path / "partial_transfers.json", retention_days=0, clock=lambda: next(values)
        )
        registry.record(_record("any.txt"))

        assert [p.relative_path for p in registry.expired()] == ["any.txt"]
