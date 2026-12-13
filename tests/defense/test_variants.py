from __future__ import annotations

from flaskproof.contracts.enums import CaseKind, Confidence, FindingClass
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.defense.variants import attack_cases


def _finding(finding_class: FindingClass, method: str = "GET") -> Finding:
    fp = compute_fingerprint(
        finding_class=finding_class,
        method=method,
        path="/search",
        param="q",
        sink="",
    )
    meta = CLASS_TAXONOMY[finding_class]
    return Finding(
        id=compute_finding_id(
            scan_id="scan-1",
            finding_class=finding_class,
            method=method,
            path="/search",
            param="q",
            sink="",
        ),
        fingerprint=fp,
        finding_class=finding_class,
        title=meta.title,
        cwe=meta.cwe,
        owasp=meta.owasp,
        url="http://127.0.0.1:5000/search",
        method=method,
        path="/search",
        param="q",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(),
        remediation_id=meta.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def test_sqli_attack_cases_include_original_and_variants() -> None:
    cases = attack_cases(_finding(FindingClass.SQLI_ERROR), ["' OR 1=1"])
    originals = [c for c in cases if c.kind == CaseKind.ATTACK_ORIGINAL]
    variants = [c for c in cases if c.kind == CaseKind.ATTACK_VARIANT]
    assert len(originals) == 1
    assert len(variants) == 4
    labels = {c.label for c in variants}
    assert {"url_double_encoded", "case_swapped", "comment_split", "tab_whitespace"} == labels
    assert all(c.query for c in cases)


def test_xss_attack_cases_include_html_entity_and_post_form() -> None:
    cases = attack_cases(_finding(FindingClass.XSS_REFLECTED, method="POST"), ["<qx7abcd1234>"])
    variants = [c for c in cases if c.kind == CaseKind.ATTACK_VARIANT]
    assert any(c.label == "html_entity" for c in variants)
    assert all(c.form and not c.query for c in cases)


def test_empty_original_payloads_returns_empty() -> None:
    assert attack_cases(_finding(FindingClass.SQLI_ERROR), []) == ()
