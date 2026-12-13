from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import CaseKind, FindingClass, HttpMethod, MitigationStatus, RuleKind

RETEST_LIMITATION = (
    "Mitigated for tested cases only. The virtual patch does not remove the underlying defect "
    "and is not a complete fix; apply the guided code remediation."
)


@dataclass(frozen=True, slots=True, kw_only=True)
class VirtualPatchRule:
    rule_id: str
    finding_fingerprint: str
    finding_class: FindingClass
    kind: RuleKind
    method: HttpMethod | None = None
    path: str
    param: str | None = None
    patterns: tuple[str, ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    cookie_flags: tuple[str, ...] = ()
    max_decode_rounds: int = 2
    fail_closed: bool = True
    description: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class VirtualPatchRuleSet:
    schema_version: str = "1.0"
    generated_at: str = ""
    rules: tuple[VirtualPatchRule, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class RetestCase:
    case_id: str
    kind: CaseKind
    label: str
    method: HttpMethod
    path: str
    query: tuple[tuple[str, str], ...] = ()
    form: tuple[tuple[str, str], ...] = ()
    role: str = "anonymous"


@dataclass(frozen=True, slots=True, kw_only=True)
class CaseOutcome:
    case_id: str
    kind: CaseKind
    status: int
    blocked: bool
    passed: bool
    similarity_to_baseline: float | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class RetestResult:
    finding_fingerprint: str
    virtual_patch_id: str | None
    status: MitigationStatus
    attack_total: int = 0
    attack_blocked: int = 0
    benign_total: int = 0
    benign_passed: int = 0
    outcomes: tuple[CaseOutcome, ...] = ()
    notes: tuple[str, ...] = ()
    limitation: str = RETEST_LIMITATION


@dataclass(frozen=True, slots=True, kw_only=True)
class RegressionDiff:
    before_fingerprints: tuple[str, ...]
    after_fingerprints: tuple[str, ...]
    resolved: tuple[str, ...]
    remaining: tuple[str, ...]
    introduced: tuple[str, ...]
