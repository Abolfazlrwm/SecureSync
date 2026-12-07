"""A token-bucket byte-rate limiter for the transfer paths (ADR-0031).

SecureSync is a background daemon: its reason to exist is to keep
directories in sync without getting in anyone's way. On a LAN that is
usually moot — but on a VPN or a metered uplink, an unthrottled push
of a multi-gigabyte directory will saturate the line for everything
else sharing it. The limiter turns "sync everything as fast as the
wire allows" into "sync at a rate the user chose".

A token bucket rather than a fixed sleep-per-chunk, because chunk
sends arrive in bursts and a fixed sleep either wastes idle capacity
(too slow) or bursts past the chosen rate (too fast). Tokens
accumulate at ``bytes_per_second`` up to a burst capacity, a send
spends tokens proportional to its size, and a send that outruns the
bucket waits only as long as the *deficit* takes to refill — idle
time between files is banked, exactly as a user expects "1 MiB/s"
to behave.

The clock and the sleep are injectable. Production uses
``time.monotonic`` and ``asyncio.sleep``; tests substitute a
controllable clock and an instant sleep that advances it, so the
pacing mathematics is verified without any real waiting.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable

import structlog

logger = structlog.get_logger()


class TokenBucketRateLimiter:
    """Classic token bucket over bytes, with injectable time.

    Args:
        bytes_per_second: The steady-state refill rate. Must be > 0.
        burst_bytes: Maximum banked tokens. At least one full chunk
            should fit, so a send after an idle period never waits for
            tokens it has effectively already earned; the wiring in
            `main.py` uses two chunk sizes.
        clock: Monotonic seconds source. Defaults to
            :func:`time.monotonic`.
        sleep: The waiter. Defaults to :func:`asyncio.sleep`; tests
            substitute an instant sleep that advances the fake clock.
    """

    def __init__(
        self,
        bytes_per_second: float,
        burst_bytes: float,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        """Initialize with the refill rate, the burst, and injectable time."""
        if not math.isfinite(bytes_per_second) or bytes_per_second <= 0:
            raise ValueError("bytes_per_second must be positive; 0 means 'no limiter'")
        if not math.isfinite(burst_bytes) or burst_bytes < 1:
            raise ValueError("burst_bytes must be positive and hold at least one byte")
        self._rate = float(bytes_per_second)
        self._capacity = float(burst_bytes)
        self._clock = clock or time.monotonic
        self._sleep = sleep or asyncio.sleep
        self._tokens = self._capacity
        self._last_refill = self._clock()

    @property
    def rate(self) -> float:
        """The configured steady-state rate, bytes per second."""
        return self._rate

    @property
    def burst_bytes(self) -> int:
        """Maximum whole bytes the bucket can bank."""
        return int(self._capacity)

    async def reserve(self, n_bytes: int) -> None:
        """Reserve logical bytes for a request which may exceed a single burst."""
        if n_bytes < 0:
            raise ValueError("byte count must be nonnegative")
        while n_bytes:
            step = min(n_bytes, self.burst_bytes)
            await self.acquire(step)
            n_bytes -= step

    async def acquire(self, n_bytes: int) -> None:
        """Spend ``n_bytes`` tokens, waiting for the refill if short.

        Returns immediately when the bucket can cover the request
        (the common case after any idle time, thanks to the burst);
        otherwise sleeps exactly as long as the deficit needs at the
        refill rate, then re-checks — the loop, not the arithmetic,
        is the source of truth, which keeps the pacing correct even
        if the clock jumps or another coroutine spends tokens in
        between.

        Raises:
            ValueError: If ``n_bytes`` exceeds the burst capacity.
                Tokens are capped at the burst, so such a request
                could never be satisfied — it would wait forever. The
                wiring keeps the burst at two chunk sizes, so this can
                only happen on a wiring mistake, and a wiring mistake
                should fail loudly rather than deadlock a transfer.
        """
        if n_bytes < 0:
            raise ValueError("byte count must be nonnegative")
        if n_bytes > self._capacity:
            raise ValueError(
                f"request of {n_bytes} bytes exceeds the burst capacity "
                f"({self._capacity} bytes); no rate can ever satisfy it"
            )
        while True:
            now = self._clock()
            elapsed = now - self._last_refill
            if elapsed > 0:
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                self._last_refill = now

            if self._tokens >= n_bytes:
                self._tokens -= n_bytes
                return

            deficit = n_bytes - self._tokens
            wait = deficit / self._rate
            logger.debug(
                "rate_limit_wait",
                bytes=n_bytes,
                deficit_bytes=deficit,
                wait_seconds=round(wait, 4),
            )
            await self._sleep(wait)
