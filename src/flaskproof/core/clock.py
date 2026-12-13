from __future__ import annotations

import time
from datetime import UTC, datetime


class SystemClock:
    def now_iso(self) -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)


class FixedClock:
    def __init__(self, start_iso: str, tick: float = 0.0) -> None:
        self._start_iso = start_iso
        self._now = 0.0
        self._tick = tick

    def now_iso(self) -> str:
        return self._start_iso

    def monotonic(self) -> float:
        current = self._now
        if self._tick:
            self._now += self._tick
        return current

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self._now += seconds
