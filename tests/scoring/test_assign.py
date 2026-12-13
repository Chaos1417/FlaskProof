from __future__ import annotations

import pytest

from flaskproof.contracts.enums import Confidence, FindingClass, PolicyRating, Severity
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.scoring.assign import assign_scores


def _make_finding(
    finding_class: FindingClass,
    *,
    confidence: Confidence | None = None,
    sink: str = "q",
) -> Finding:
    info = CLASS_TAXONOMY[finding_class]
    conf = confidence if confidence is not None else info.confirmed_tier
    fp = compute_fingerprint(
        finding_class=finding_class,
        method="GET",
        path="/test",
        param="q",
        sink=sink,
    )
    fid = compute_finding_id(
        scan_id="scan-1",
        finding_class=finding_class,
        method="GET",
        path="/test",
        param="q",
        sink=sink,
    )
    return Finding(
        id=fid,
        fingerprint=fp,
        finding_class=finding_class,
        title=info.title,
        cwe=info.cwe,
        owasp=info.owasp.value,
        url="http://127.0.0.1:5000/test",
        method="GET",
        path="/test",
        param="q",
        sink=sink,
        role="anonymous",
        confidence=conf,
        evidence=Evidence(baseline_hash="abc123"),
        remediation_id=info.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


@pytest.mark.parametrize(
    ("finding_class", "expected_base", "expected_severity"),
    [
        (FindingClass.SQLI_ERROR, 7.5, Severity.HIGH),
        (FindingClass.SQLI_BOOLEAN, 7.5, Severity.HIGH),
        (FindingClass.SQLI_TIME, 7.5, Severity.HIGH),
        (FindingClass.XSS_REFLECTED, 6.1, Severity.MEDIUM),
        (FindingClass.XSS_STORED, 6.1, Severity.MEDIUM),
        (FindingClass.PATH_TRAVERSAL, 5.3, Severity.MEDIUM),
        (FindingClass.OPEN_REDIRECT, 4.3, Severity.MEDIUM),
        (FindingClass.CSRF, 4.3, Severity.MEDIUM),
        (FindingClass.CORS_MISCONFIG, 4.3, Severity.MEDIUM),
        (FindingClass.COMMAND_ECHO, 9.8, Severity.CRITICAL),
        (FindingClass.DEBUG_EXPOSED, 9.8, Severity.CRITICAL),
        (FindingClass.IDOR, 6.5, Severity.MEDIUM),
        (FindingClass.FORCED_BROWSING, 6.5, Severity.MEDIUM),
        (FindingClass.SESSION_FIXATION, 8.1, Severity.HIGH),
    ],
)
def test_assign_scores_confirmed_classes(
    finding_class: FindingClass,
    expected_base: float,
    expected_severity: Severity,
) -> None:
    original = _make_finding(finding_class)
    (scored,) = assign_scores((original,))
    assert scored.cvss is not None
    assert scored.cvss.base == expected_base
    assert scored.cvss.severity is expected_severity
    assert scored.cvss.assumptions == CLASS_TAXONOMY[finding_class].cvss_assumptions
    assert scored.policy_rating is None
    assert scored.id == original.id
    assert scored.fingerprint == original.fingerprint
    assert scored.confidence is original.confidence
    assert scored.evidence == original.evidence


@pytest.mark.parametrize(
    ("finding_class", "sink", "expected_rating"),
    [
        (FindingClass.SECURITY_HEADER, "content-security-policy", PolicyRating.LOW),
        (FindingClass.COOKIE_FLAG, "secure", PolicyRating.LOW),
        (FindingClass.COOKIE_FLAG, "samesite", PolicyRating.LOW),
        (FindingClass.COOKIE_FLAG, "httponly", PolicyRating.MEDIUM),
        (FindingClass.ERROR_LEAK, "traceback", PolicyRating.LOW),
    ],
)
def test_assign_scores_policy_observations(
    finding_class: FindingClass,
    sink: str,
    expected_rating: PolicyRating,
) -> None:
    original = _make_finding(finding_class, sink=sink)
    (scored,) = assign_scores((original,))
    assert scored.cvss is None
    assert scored.policy_rating is expected_rating


@pytest.mark.parametrize("confidence", [Confidence.PROBABLE, Confidence.INCONCLUSIVE])
def test_assign_scores_leaves_unconfirmed_without_score_or_rating(
    confidence: Confidence,
) -> None:
    original = _make_finding(FindingClass.SQLI_ERROR, confidence=confidence)
    (scored,) = assign_scores((original,))
    assert scored.cvss is None
    assert scored.policy_rating is None
    assert scored.id == original.id
    assert scored.fingerprint == original.fingerprint


def test_assign_scores_preserves_input_order() -> None:
    f1 = _make_finding(FindingClass.OPEN_REDIRECT)
    f2 = _make_finding(FindingClass.COMMAND_ECHO)
    f3 = _make_finding(FindingClass.COOKIE_FLAG, sink="httponly")
    scored = assign_scores((f1, f2, f3))
    assert [f.fingerprint for f in scored] == [f1.fingerprint, f2.fingerprint, f3.fingerprint]
