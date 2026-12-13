from __future__ import annotations

from flaskproof.contracts.enums import BudgetPhase, ScanStatus


class ScanAborted(Exception):
    def __init__(self, status: ScanStatus, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class ScopeConfigError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class PhaseBudgetExhausted(Exception):
    def __init__(self, phase: BudgetPhase) -> None:
        super().__init__(f"budget exhausted for phase {phase.value}")
        self.phase = phase


class WallClockExceeded(Exception):
    def __init__(self, detail: str = "wall clock limit exceeded") -> None:
        super().__init__(detail)
        self.detail = detail
