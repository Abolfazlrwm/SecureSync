"""In-memory store for layouts peers announced they are about to push (ADR-0034).

The manifest exchange transport records an announcement when a push
request carries one and it validates; the push receiver
(:class:`~securesync.application.use_cases.receive_pushed_files.ReceivePushedFilesUseCase`)
looks the layout back up when the fingerprinted push arrives, so a
delta push whose omitted chunks sit at shifted offsets can still be
assembled exactly (see ``docs/adr/0034-delta-layout-announcement.md``).

Unlike the parked-partial registry (ADR-0032), this state is
deliberately *not* persisted: an announcement only matters while the
push it describes is in flight, and a daemon restart loses in-flight
pushes anyway (the sender retries from its own state). What the store
must guarantee is bounds — a hostile or buggy peer cannot accumulate
unbounded layout entries — and expiry, so an announcement for a push
that never arrived cannot sit forever. Both are enforced here: an
entry budget with oldest-first eviction, and a retention window swept
by the same housekeeping pass that expires parked partials.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable

import structlog

from securesync.domain.manifest_exchange import AnnouncedLayout, AnnouncedLayoutStore

logger = structlog.get_logger(__name__)

#: How many distinct (path, fingerprint) announcements may be live at
#: once. Each entry is one file's layout for one push attempt; a device
#: under attack by announcement spam still holds a bounded map.
_MAX_ENTRIES = 128

#: How long an announcement may sit without its push arriving before
#: :meth:`expire` drops it. Pushes complete in seconds at dial-up
#: speeds; a minute is orders of magnitude above any legitimate
#: assembly, and far below the partial-transfer timeout a resumed
#: attempt works against.
_RETENTION_SECONDS = 60.0


class InMemoryAnnouncedLayoutStore(AnnouncedLayoutStore):
    """Keeps announced layouts in memory, bounded and expiring."""

    def __init__(
        self,
        *,
        max_entries: int = _MAX_ENTRIES,
        retention_seconds: float = _RETENTION_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize the store.

        Args:
            max_entries: Live-entry budget. Recording past it evicts
                the oldest entry (insertion order, not expiry order).
            retention_seconds: How long an entry may sit before
                :meth:`expire` drops it. ``0`` or less expires
                everything immediately.
            clock: Monotonic time source, injectable for tests.
        """
        self._max_entries = max(1, max_entries)
        self._retention_seconds = retention_seconds
        self._clock = clock
        # Insertion-ordered: oldest-first eviction on overflow.
        self._entries: OrderedDict[tuple[str, str], tuple[AnnouncedLayout, float]] = OrderedDict()

    def record(self, relative_path: str, layout: AnnouncedLayout) -> bool:
        """Store an announced layout; see :meth:`AnnouncedLayoutStore.record`."""
        if self._retention_seconds <= 0:
            return False
        key = (relative_path, layout.fingerprint)
        self._entries.pop(key, None)
        while len(self._entries) >= self._max_entries:
            evicted_key, _ = self._entries.popitem(last=False)
            logger.debug("announced_layout_evicted", relative_path=evicted_key[0])
        self._entries[key] = (layout, self._clock())
        return True

    def lookup(self, relative_path: str, fingerprint: str) -> AnnouncedLayout | None:
        """Return the matching announcement; see the port for the miss contract."""
        entry = self._entries.get((relative_path, fingerprint))
        if entry is None:
            return None
        layout, recorded_at = entry
        if self._retention_seconds <= 0 or self._clock() - recorded_at > self._retention_seconds:
            # Expired in place: drop it so the caller's next lookup is
            # also honest about the miss.
            self._entries.pop((relative_path, fingerprint), None)
            return None
        return layout

    def clear(self, relative_path: str, fingerprint: str) -> None:
        """Drop the matching announcement; see :meth:`AnnouncedLayoutStore.clear`."""
        self._entries.pop((relative_path, fingerprint), None)

    def expire(self) -> None:
        """Drop every announcement past its retention window."""
        now = self._clock()
        expired = [
            key
            for key, (_, recorded_at) in self._entries.items()
            if now - recorded_at > self._retention_seconds
        ]
        for key in expired:
            self._entries.pop(key, None)
        if expired:
            logger.debug("announced_layouts_expired", count=len(expired))
