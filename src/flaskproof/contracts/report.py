from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.coverage import CoverageRow
from flaskproof.contracts.defense import RetestResult
from flaskproof.contracts.enums import HttpMethod, ScanStatus, ScopeCode
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats

DISCLAIMERS = (
    "Confirmed means the stated oracle passed in the configured lab, not that the issue is exploitable in every environment.",
    "Reflected and stored XSS are confirmed as unsafe HTML contexts; no browser or DOM execution was attempted.",
    "Virtual patches are temporary mitigations labelled MITIGATED_FOR_TESTED_CASES at best; code remediation is still required.",
    "Passive policy observations carry a policy rating and no CVSS score unless impact was demonstrated.",
    "All data in this report comes from an authorized local lab; secrets, cookies and tokens are redacted.",
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolInfo:
    name: str = "FlaskProof"
    version: str = "1.0.0"
    schema_version: str = "1.0"


@dataclass(frozen=True, slots=True, kw_only=True)
class ScopeDenial:
    timestamp: str
    method: HttpMethod
    url: str
    code: ScopeCode
    detail: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanStats:
    requests_sent: int = 0
    urls_crawled: int = 0
    endpoints_tested: int = 0
    parameters_tested: int = 0
    scope_denials: int = 0
    elapsed_seconds: float = 0.0
    requests_by_phase: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanResult:
    scan_id: str
    status: ScanStatus
    target: Origin
    started_at: str
    finished_at: str
    limits: SafetyLimits
    enabled_detectors: tuple[str, ...]
    findings: tuple[Finding, ...]
    stats: ScanStats
    crawl: CrawlStats
    scope_denials: tuple[ScopeDenial, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class RemediationSnippet:
    remediation_id: str
    title: str
    explanation: str
    vulnerable_snippet: str
    fixed_snippet: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessoryFinding:
    tool: str
    rule_id: str
    path: str
    line: int
    message: str
    severity: str


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessorySection:
    label: str = "ACCESSORY OUTPUT - excluded from core scanner metrics"
    tools_run: tuple[str, ...] = ()
    findings: tuple[AccessoryFinding, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanReport:
    tool: ToolInfo
    scan_id: str
    status: ScanStatus
    target: Origin
    started_at: str
    finished_at: str
    limits: SafetyLimits
    stats: ScanStats
    enabled_detectors: tuple[str, ...]
    findings: tuple[Finding, ...]
    remediations: tuple[RemediationSnippet, ...]
    retests: tuple[RetestResult, ...]
    coverage: tuple[CoverageRow, ...]
    scope_denials: tuple[ScopeDenial, ...]
    disclaimers: tuple[str, ...] = DISCLAIMERS
    accessory: AccessorySection | None = None
