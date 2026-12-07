"""Unit tests for the token-bucket rate limiter (ADR-0031).

The pacing mathematics is verified against a controllable clock and an
instant sleep that advances it — no real waiting anywhere, so the
tests are exact and fast. The properties pinned here:

* a positive rate and burst are mandatory (0 means "no limiter", and
  the wiring guarantees no limiter object exists in that case);
* banked tokens cover a burst immediately — idling earns throughput;
* a send that outruns the bucket waits exactly deficit/rate, and the
  wait is recomputed from the clock on the next loop iteration;
* a request larger than the burst can never be satisfied — that is a
  wiring error, rejected loudly instead of deadlocking the transfer.
"""

from __future__ import annotations

import pytest

from securesync.shared.rate_limit import TokenBucketRateLimiter


class FakeClock:
    """A controllable monotonic clock, in fake seconds."""

    def __init__(self) -> None:
        """Start at t=0."""
        self.now = 0.0

    def __call__(self) -> float:
        """Return the current fake time."""
        return self.now

    def advance(self, seconds: float) -> None:
        """Move the clock forward."""
        self.now += seconds


def _limiter(
    clock: FakeClock,
    rate: float,
    burst: float,
    waits: list[float],
) -> TokenBucketRateLimiter:
    async def instant_sleep(seconds: float) -> None:
        """Advance the fake clock by exactly the wait the bucket asked for."""
        waits.append(seconds)
        clock.advance(seconds)

    return TokenBucketRateLimiter(rate, burst, clock=clock, sleep=instant_sleep)


def test_rejects_non_positive_rate() -> None:
    with pytest.raises(ValueError, match="positive"):
        TokenBucketRateLimiter(0, 1024)


def test_rejects_non_positive_burst() -> None:
    with pytest.raises(ValueError, match="positive"):
        TokenBucketRateLimiter(1024, 0)


async def test_burst_is_available_immediately() -> None:
    clock = FakeClock()
    waits: list[float] = []
    limiter = _limiter(clock, rate=1000, burst=2000, waits=waits)

    await limiter.acquire(2000)

    assert waits == []
    assert clock.now == 0.0


async def test_send_outrunning_the_bucket_waits_the_deficit_over_rate() -> None:
    clock = FakeClock()
    waits: list[float] = []
    limiter = _limiter(clock, rate=1000, burst=2000, waits=waits)

    await limiter.acquire(2000)  # banked burst, no wait
    await limiter.acquire(2000)  # bucket empty: 2000 tokens at 1000 B/s

    assert waits == [2.0]
    assert clock.now == 2.0


async def test_idle_time_is_banked() -> None:
    """Tokens accrue while nothing sends, up to the burst."""
    clock = FakeClock()
    waits: list[float] = []
    limiter = _limiter(clock, rate=1000, burst=2000, waits=waits)

    await limiter.acquire(2000)  # drains the bucket
    clock.advance(4.0)  # idle: 4 s × 1000 B/s, capped at the 2000 burst

    await limiter.acquire(2000)

    assert waits == []


async def test_partial_refill_is_used_before_waiting() -> None:
    clock = FakeClock()
    waits: list[float] = []
    limiter = _limiter(clock, rate=1000, burst=2000, waits=waits)

    await limiter.acquire(1500)  # spends most of the burst
    await limiter.acquire(1500)  # 500 banked + 1000 more needed at 1000 B/s

    assert waits == [1.0]


async def test_a_request_larger_than_the_burst_is_refused() -> None:
    """Unsatisfiable waits would deadlock a transfer; fail loudly instead."""
    clock = FakeClock()
    waits: list[float] = []
    limiter = _limiter(clock, rate=1000, burst=2000, waits=waits)

    with pytest.raises(ValueError, match="burst"):
        await limiter.acquire(4000)


async def test_rate_is_reported() -> None:
    limiter = TokenBucketRateLimiter(512, 1024)
    assert limiter.rate == 512


async def test_reserve_spans_multiple_bursts_without_real_sleep() -> None:
    clock, waits = FakeClock(), []
    limiter = _limiter(clock, rate=1000, burst=1000, waits=waits)
    await limiter.reserve(2500)
    assert waits == [1.0, 0.5]


@pytest.mark.parametrize("rate", [float("nan"), float("inf")])
def test_invalid_rate_cannot_create_a_bucket(rate) -> None:
    with pytest.raises(ValueError):
        TokenBucketRateLimiter(rate, 1024)
