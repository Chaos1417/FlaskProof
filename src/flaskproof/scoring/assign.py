from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from flaskproof.contracts.enums import CONFIRMED_TIERS, Confidence, FindingClass, PolicyRating
from flaskproof.contracts.findings import CvssResult, Finding
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.scoring.cvss31 import base_score, parse_vector, severity


def _score_finding(finding: Finding) -> Finding:
    info = CLASS_TAXONOMY[finding.finding_class]
    if finding.confidence in CONFIRMED_TIERS and info.cvss_vector is not None:
        vector = f"CVSS:3.1/{info.cvss_vector}"
        score = base_score(parse_vector(vector))
        cvss = CvssResult(
            vector=vector,
            base=score,
            severity=severity(score),
            assumptions=info.cvss_assumptions,
        )
        return replace(finding, cvss=cvss, policy_rating=None)
    if finding.confidence is Confidence.POLICY_OBSERVATION:
        rating = (
            PolicyRating.MEDIUM
            if finding.finding_class is FindingClass.COOKIE_FLAG
            and finding.sink.strip().lower() == "httponly"
            else info.policy_rating
        )
        return replace(finding, cvss=None, policy_rating=rating)
    return replace(finding, cvss=None, policy_rating=None)


def assign_scores(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    return tuple(_score_finding(finding) for finding in findings)
