from __future__ import annotations

import pytest

from flaskproof.contracts.enums import BudgetPhase
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, SafetyLimits
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.errors import WallClockExceeded


def test_budget_charges_and_clamps_limits() -> None:
    clock = FixedClock("2026-01-01T00:00:00Z")
    limits = SafetyLimits(max_requests=5000, max_urls=200)
    plan = BudgetPlan(crawl=2, sqli=3, xss=1, injection_other=1, access_config=1, reserve=1)
    tracker = BudgetTracker(limits, plan, clock)
    assert tracker.remaining(BudgetPhase.CRAWL) == 2
    assert tracker.try_charge(BudgetPhase.CRAWL)
    assert tracker.try_charge(BudgetPhase.CRAWL)
    assert not tracker.try_charge(BudgetPhase.CRAWL)
    assert tracker.exhausted(BudgetPhase.CRAWL)
    assert tracker.sent == 2
    assert not tracker.exhausted(BudgetPhase.SQLI)
    assert dict(tracker.by_phase())["crawl"] == 2
    for _ in range(HARD_LIMITS.max_urls):
        assert tracker.note_url()
    assert not tracker.note_url()
    assert tracker.urls == HARD_LIMITS.max_urls


def test_budget_wall_clock_exceeded() -> None:
    clock = FixedClock("2026-01-01T00:00:00Z")
    tracker = BudgetTracker(SafetyLimits(wall_clock_seconds=10), BudgetPlan(), clock)
    tracker.check_wall_clock()
    clock.sleep(10.0)
    with pytest.raises(WallClockExceeded):
        tracker.check_wall_clock()
