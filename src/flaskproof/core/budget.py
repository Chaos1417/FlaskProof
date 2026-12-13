from __future__ import annotations

from flaskproof.contracts.enums import BudgetPhase
from flaskproof.contracts.protocols import Clock
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, SafetyLimits
from flaskproof.core.errors import WallClockExceeded


class BudgetTracker:
    def __init__(self, limits: SafetyLimits, plan: BudgetPlan, clock: Clock) -> None:
        self._limits = limits.clamp_to(HARD_LIMITS)
        self._clock = clock
        self._start_monotonic = clock.monotonic()
        self._sent = 0
        self._urls = 0
        self._phase_limits: dict[BudgetPhase, int] = {
            BudgetPhase.CRAWL: plan.crawl,
            BudgetPhase.SQLI: plan.sqli,
            BudgetPhase.XSS: plan.xss,
            BudgetPhase.INJECTION_OTHER: plan.injection_other,
            BudgetPhase.ACCESS_CONFIG: plan.access_config,
            BudgetPhase.RESERVE: plan.reserve,
            BudgetPhase.RETEST: self._limits.max_requests,
        }
        self._counts: dict[BudgetPhase, int] = dict.fromkeys(BudgetPhase, 0)

    @property
    def sent(self) -> int:
        return self._sent

    @property
    def urls(self) -> int:
        return self._urls

    def remaining(self, phase: BudgetPhase) -> int:
        global_rem = self._limits.max_requests - self._sent
        phase_rem = self._phase_limits[phase] - self._counts[phase]
        return max(0, min(global_rem, phase_rem))

    def exhausted(self, phase: BudgetPhase) -> bool:
        return self.remaining(phase) <= 0

    def try_charge(self, phase: BudgetPhase) -> bool:
        if self.exhausted(phase):
            return False
        self._counts[phase] += 1
        self._sent += 1
        return True

    def by_phase(self) -> tuple[tuple[str, int], ...]:
        return tuple((phase.value, self._counts[phase]) for phase in BudgetPhase)

    def elapsed(self) -> float:
        return max(0.0, self._clock.monotonic() - self._start_monotonic)

    def check_wall_clock(self) -> None:
        if self.elapsed() >= float(self._limits.wall_clock_seconds):
            raise WallClockExceeded()

    def note_url(self) -> bool:
        if self._urls >= self._limits.max_urls:
            return False
        self._urls += 1
        return True
