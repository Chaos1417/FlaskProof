from __future__ import annotations

from flaskproof.contracts.protocols import Clock


class TokenBucket:
    def __init__(self, rate_per_second: float, clock: Clock) -> None:
        self._rate = max(0.001, float(rate_per_second))
        self._capacity = max(1.0, self._rate)
        self._tokens = self._capacity
        self._clock = clock
        self._last = clock.monotonic()
        self._paused_until = self._last

    def _refill(self, now: float) -> None:
        if now > self._last:
            elapsed = now - self._last
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last = now

    def pause(self, seconds: float) -> None:
        if seconds <= 0:
            return
        until = self._clock.monotonic() + seconds
        if until > self._paused_until:
            self._paused_until = until

    def acquire(self) -> None:
        now = self._clock.monotonic()
        if now < self._paused_until:
            self._clock.sleep(self._paused_until - now)
            now = self._clock.monotonic()
        self._refill(now)
        if self._tokens < 1.0:
            wait = (1.0 - self._tokens) / self._rate
            self._clock.sleep(wait)
            self._refill(self._clock.monotonic())
        self._tokens = max(0.0, self._tokens - 1.0)
