from __future__ import annotations

from dataclasses import dataclass, field

from flaskproof.contracts.enums import Confidence, FindingClass, PolicyRating, Severity


@dataclass(frozen=True, slots=True, kw_only=True)
class Evidence:
    baseline_hash: str = ""
    probe_hashes: tuple[str, ...] = ()
    similarity: float | None = None
    canary: str | None = None
    context: str | None = None
    redacted_excerpt: str = ""
    metrics: tuple[tuple[str, float], ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class CvssResult:
    vector: str
    base: float
    severity: Severity
    assumptions: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    id: str
    fingerprint: str
    finding_class: FindingClass = field(metadata={"json": "class"})
    title: str
    cwe: str
    owasp: str
    url: str
    method: str
    path: str
    param: str
    sink: str
    role: str
    confidence: Confidence
    evidence: Evidence
    cvss: CvssResult | None = None
    policy_rating: PolicyRating | None = None
    remediation_id: str
    virtual_patch_id: str | None = None
    accessory: bool = False
    scan_id: str
    timestamp: str
