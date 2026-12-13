from __future__ import annotations

from flaskproof.core.clock import FixedClock
from flaskproof.core.ratelimit import TokenBucket


def test_token_bucket_rate_limit_and_pause_with_fixed_clock() -> None:
    clock = FixedClock("2026-01-01T00:00:00Z")
    bucket = TokenBucket(2.0, clock)
    bucket.acquire()
    bucket.acquire()
    assert clock.monotonic() == 0.0
    bucket.acquire()
    assert clock.monotonic() == 0.5
    bucket.pause(3.0)
    bucket.acquire()
    assert clock.monotonic() == 3.5
