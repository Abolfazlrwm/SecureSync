"""Registry of files whose latest change arrived from a peer, not locally.

Why this exists: a running daemon watches its own sync directory (see
``AutoSyncFileObserver``), and two of its own code paths legitimately
write files *into* that directory — the push receiver
(``ReceivePushedFilesUseCase``) and the pull half of ``SyncFileUseCase``.
Without suppression, the watcher sees those writes as if the local user
had made them, bumps this device's own counter in the version vector,
and from then on the *sender's* next version looks concurrent with this
device's received version. The direction resolver then calls the
sender's follow-up edit a conflict, and last-writer-wins can overwrite
the sender's fresh edit with the stale copy it just received.

Recording a path here right after a peer-driven write lets the watcher
recognize its own echo and ignore it. The suppression is a short time
window rather than a one-shot flag because one write can produce
several filesystem events (create + several modifies) spread over a
moment; a window long enough to cover them all is simpler and more
robust than counting events.

Trade-off, stated plainly: a genuinely local edit made within the
window after a peer-driven write to the *same* file is also suppressed
and will not auto-sync until its next event. The window is short (ten
seconds) and the alternative — correlated event counting — is racy
across the watchdog thread boundary; the trade is documented here and
in the troubleshooting docs rather than hidden.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import structlog

logger = structlog.get_logger(__name__)

#: How long a peer-driven write suppresses watcher events for its path.
DEFAULT_WINDOW_SECONDS = 10.0


class RecentlyReceivedFiles:
    """Remembers which paths were recently written by the receive path."""

    def __init__(
        self,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize the registry.

        Args:
            window_seconds: How long a recorded path stays suppressed.
            clock: Monotonic clock, injectable so tests can advance time.
        """
        self._window_seconds = window_seconds
        self._clock = clock
        self._received_at: dict[str, float] = {}

    def record(self, relative_path: str) -> None:
        """Mark ``relative_path`` as just written by the receive path."""
        self._prune()
        self._received_at[relative_path] = self._clock()
        logger.debug("received_path_recorded", relative_path=relative_path)

    def should_skip(self, relative_path: str) -> bool:
        """Whether watcher events for this path are still within the window."""
        self._prune()
        return relative_path in self._received_at

    def _prune(self) -> None:
        """Drop entries older than the window."""
        now = self._clock()
        expired = [
            path
            for path, received_at in self._received_at.items()
            if now - received_at >= self._window_seconds
        ]
        for path in expired:
            del self._received_at[path]
