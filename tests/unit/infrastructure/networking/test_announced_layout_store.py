"""Unit tests for the in-memory store of announced push layouts (ADR-0034).

The store is the transient state between the manifest exchange (which
records announcements) and the push receiver (which reads them back).
Its guarantees are bounds and expiry: a hostile or buggy peer cannot
accumulate unbounded layouts, and an announcement whose push never
arrived cannot sit forever.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from securesync.domain.chunk import ChunkAlgorithm, ChunkCollection, ChunkHash, ChunkMetadata
from securesync.domain.manifest_exchange import AnnouncedLayout
from securesync.infrastructure.networking.announced_layout_store import (
    InMemoryAnnouncedLayoutStore,
)


def _layout(fingerprint: str, *, chunk_count: int = 2) -> AnnouncedLayout:
    chunks = tuple(
        ChunkMetadata(
            chunk_id=f"chunk-{index}",
            index=index,
            size=4,
            offset=index * 4,
            chunk_hash=ChunkHash(
                algorithm=ChunkAlgorithm.SHA256,
                digest=hashlib.sha256(f"{fingerprint}-{index}".encode()).hexdigest(),
            ),
        )
        for index in range(chunk_count)
    )
    return AnnouncedLayout(
        fingerprint=fingerprint,
        collection=ChunkCollection(
            source_path=Path("/elsewhere/report.md"),
            chunk_size=4,
            total_size=4 * chunk_count,
            chunks=chunks,
        ),
    )


class TestRecordAndLookup:
    def test_roundtrip_by_path_and_fingerprint(self) -> None:
        store = InMemoryAnnouncedLayoutStore()
        layout = _layout("f" * 64)

        assert store.record("report.md", layout) is True
        assert store.lookup("report.md", "f" * 64) is layout

    def test_lookup_misses_for_other_path_or_fingerprint(self) -> None:
        store = InMemoryAnnouncedLayoutStore()
        store.record("report.md", _layout("f" * 64))

        assert store.lookup("other.md", "f" * 64) is None
        assert store.lookup("report.md", "0" * 64) is None

    def test_rerecording_replaces_the_entry(self) -> None:
        store = InMemoryAnnouncedLayoutStore()
        store.record("report.md", _layout("f" * 64, chunk_count=1))
        replacement = _layout("f" * 64, chunk_count=5)

        store.record("report.md", replacement)

        assert store.lookup("report.md", "f" * 64) is replacement

    def test_clear_removes_only_the_matching_entry(self) -> None:
        store = InMemoryAnnouncedLayoutStore()
        store.record("report.md", _layout("f" * 64))
        store.record("notes.md", _layout("0" * 64))

        store.clear("report.md", "f" * 64)

        assert store.lookup("report.md", "f" * 64) is None
        assert store.lookup("notes.md", "0" * 64) is not None
        store.clear("report.md", "f" * 64)  # clearing a miss must not raise


class TestBoundsAndExpiry:
    def test_recording_past_capacity_evicts_oldest(self) -> None:
        store = InMemoryAnnouncedLayoutStore(max_entries=2)
        store.record("a.md", _layout("a" * 64))
        store.record("b.md", _layout("b" * 64))
        store.record("c.md", _layout("c" * 64))

        assert store.lookup("a.md", "a" * 64) is None  # oldest, evicted
        assert store.lookup("b.md", "b" * 64) is not None
        assert store.lookup("c.md", "c" * 64) is not None

    def test_lookup_of_an_expired_entry_misses(self) -> None:
        now = 0.0

        def clock() -> float:
            return now

        store = InMemoryAnnouncedLayoutStore(retention_seconds=60.0, clock=clock)
        store.record("report.md", _layout("f" * 64))

        now = 61.0
        assert store.lookup("report.md", "f" * 64) is None

    def test_expire_drops_every_stale_entry_and_only_those(self) -> None:
        now = 0.0

        def clock() -> float:
            return now

        store = InMemoryAnnouncedLayoutStore(retention_seconds=60.0, clock=clock)
        store.record("stale.md", _layout("a" * 64))
        now = 50.0
        store.record("fresh.md", _layout("b" * 64))
        now = 100.0

        store.expire()

        assert store.lookup("stale.md", "a" * 64) is None
        assert store.lookup("fresh.md", "b" * 64) is not None

    def test_nonpositive_retention_refuses_every_record(self) -> None:
        store = InMemoryAnnouncedLayoutStore(retention_seconds=0)

        assert store.record("report.md", _layout("f" * 64)) is False
        assert store.lookup("report.md", "f" * 64) is None
