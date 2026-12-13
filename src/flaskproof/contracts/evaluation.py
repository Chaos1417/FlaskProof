from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import (
    CoverageLevel,
    FindingClass,
    HardenedStatus,
    HttpMethod,
    ScanStatus,
    Tier,
)

PRECISION_TARGET = 0.95
RECALL_TARGET = 0.85
MAX_RUNTIME_SECONDS = 300
REPRODUCIBILITY_RUNS = 10
MANIFEST_ROW_COUNT = 28


@dataclass(frozen=True, slots=True, kw_only=True)
class GroundTruthEntry:
    entry_id: str
    finding_class: FindingClass
    match_family: str
    method: HttpMethod
    path: str
    param: str
    sink: str
    owasp: str
    cwe: str
    coverage: CoverageLevel
    tier: Tier
    hardened_status: HardenedStatus
    evidence_hint: str


@dataclass(frozen=True, slots=True, kw_only=True)
class GroundTruthManifest:
    version: str
    lab_name: str
    entries: tuple[GroundTruthEntry, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class ExcludedRow:
    entry_id: str
    reason: str


@dataclass(frozen=True, slots=True, kw_only=True)
class FamilyMetrics:
    match_family: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float | None = None
    recall: float | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class RunMetrics:
    run_index: int
    target_name: str
    status: ScanStatus
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float | None = None
    recall: float | None = None
    policy_tp: int = 0
    policy_fp: int = 0
    policy_fn: int = 0
    per_family: tuple[FamilyMetrics, ...] = ()
    excluded_rows: tuple[ExcludedRow, ...] = ()
    bonus_matches: tuple[str, ...] = ()
    false_positive_fingerprints: tuple[str, ...] = ()
    confirmed_fingerprints: tuple[str, ...] = ()
    elapsed_seconds: float = 0.0
    requests_sent: int = 0


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproducibilityResult:
    runs: int
    identical: bool
    distinct_sets: int
    mismatching_fingerprints: tuple[str, ...] = ()
    elapsed_seconds: tuple[float, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class ZapAlertMatch:
    alert: str
    cwe: str
    url: str
    param: str
    matched_entry_id: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ZapComparison:
    zap_alert_count: int
    matched: tuple[ZapAlertMatch, ...] = ()
    only_flaskproof: tuple[str, ...] = ()
    only_zap: tuple[ZapAlertMatch, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class CriterionResult:
    name: str
    threshold: str
    observed: str
    passed: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class EvaluationReport:
    manifest_version: str
    manifest_sha256: str
    hardware_note: str
    vulnerable: RunMetrics
    hardened: RunMetrics
    reproducibility: ReproducibilityResult | None
    zap: ZapComparison | None
    criteria: tuple[CriterionResult, ...]
    all_passed: bool
