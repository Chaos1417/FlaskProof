from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from flaskproof.contracts.defense import VirtualPatchRuleSet
from flaskproof.contracts.enums import BudgetPhase, FindingClass
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.oracle import BaselineHandle, Observation, ResponseSummary
from flaskproof.contracts.profile import Credentials, TargetProfile
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import Origin, ScanConfig
from flaskproof.contracts.surface import Endpoint, Parameter, SurfaceMap


class Clock(Protocol):
    def now_iso(self) -> str: ...

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...


class CanaryFactory(Protocol):
    def new_canary(self) -> str: ...


class Redactor(Protocol):
    def register_secret(self, value: str) -> None: ...

    def redact_text(self, text: str) -> str: ...

    def redact_headers(self, headers: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]: ...

    def redact_pairs(self, pairs: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]: ...


class Budget(Protocol):
    def remaining(self, phase: BudgetPhase) -> int: ...

    def exhausted(self, phase: BudgetPhase) -> bool: ...


class Transport(Protocol):
    def send(self, request: HttpRequest) -> HttpResult: ...


class Oracle(Protocol):
    def baseline(self, endpoint: Endpoint) -> BaselineHandle | None: ...

    def fetch(self, request: HttpRequest) -> HttpResult: ...

    def similarity(self, left: HttpResult, right: HttpResult) -> float: ...

    def summarize(self, result: HttpResult) -> ResponseSummary: ...

    def observations(self) -> Sequence[Observation]: ...


class SessionOps(Protocol):
    def roles(self) -> tuple[str, ...]: ...

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]: ...

    def forget(self, role: str) -> None: ...

    def login(self, role: str) -> bool: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class DetectorContext:
    scan_id: str
    config: ScanConfig
    profile: TargetProfile
    oracle: Oracle
    sessions: SessionOps
    budget: Budget
    clock: Clock
    canaries: CanaryFactory
    redactor: Redactor


class ParamDetector(Protocol):
    detector_id: str
    finding_classes: tuple[FindingClass, ...]
    budget_phase: BudgetPhase

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool: ...

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]: ...


class ProfileDetector(Protocol):
    detector_id: str
    finding_classes: tuple[FindingClass, ...]
    budget_phase: BudgetPhase

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]: ...


class PassiveDetector(Protocol):
    detector_id: str
    finding_classes: tuple[FindingClass, ...]
    budget_phase: BudgetPhase

    def inspect(self, ctx: DetectorContext, observations: Sequence[Observation]) -> tuple[Finding, ...]: ...


class CredentialSource(Protocol):
    def load(self, profile: TargetProfile, auth_file: str) -> tuple[Credentials, ...]: ...


class RunningTarget(Protocol):
    origin: Origin
    profile_path: str
    auth_file: str

    def reset(self) -> None: ...

    def stop(self) -> None: ...


class TargetLauncher(Protocol):
    def start(self, *, profile_name: str, rules: VirtualPatchRuleSet | None) -> RunningTarget: ...


ScanFunction = Callable[[ScanConfig], ScanResult]
