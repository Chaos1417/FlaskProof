from __future__ import annotations

import pytest

from flaskproof.contracts.enums import Confidence, FindingClass, HttpMethod, ParamLocation, RuleKind
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint, compute_patch_id
from flaskproof.contracts.scope import Origin
from flaskproof.contracts.serde import dumps_pretty
from flaskproof.contracts.surface import Endpoint, Parameter, SurfaceMap
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.core.clock import FixedClock
from flaskproof.defense.rulegen import generate_ruleset, rule_for


def _make_finding(
    finding_class: FindingClass,
    *,
    confidence: Confidence = Confidence.CONFIRMED_BEHAVIOR,
    method: str = "GET",
    path: str = "/items",
    param: str = "id",
    sink: str = "",
    context: str | None = None,
) -> Finding:
    fp = compute_fingerprint(
        finding_class=finding_class,
        method=method,
        path=path,
        param=param,
        sink=sink,
    )
    meta = CLASS_TAXONOMY[finding_class]
    return Finding(
        id=compute_finding_id(
            scan_id="scan-1",
            finding_class=finding_class,
            method=method,
            path=path,
            param=param,
            sink=sink,
        ),
        fingerprint=fp,
        finding_class=finding_class,
        title=meta.title,
        cwe=meta.cwe,
        owasp=meta.owasp,
        url=f"http://127.0.0.1:5000{path}",
        method=method,
        path=path,
        param=param,
        sink=sink,
        role="anonymous",
        confidence=confidence,
        evidence=Evidence(context=context),
        remediation_id=meta.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


@pytest.mark.parametrize(
    "finding_class",
    [fc for fc, meta in CLASS_TAXONOMY.items() if meta.patchable],
)
def test_every_patchable_class_yields_rules(finding_class: FindingClass) -> None:
    confidence = (
        Confidence.POLICY_OBSERVATION
        if finding_class in (FindingClass.SECURITY_HEADER, FindingClass.COOKIE_FLAG, FindingClass.ERROR_LEAK)
        else Confidence.CONFIRMED_BEHAVIOR
    )
    finding = _make_finding(finding_class, confidence=confidence)
    rules = rule_for(finding, "1")
    assert len(rules) >= 1
    expected_prefix = compute_patch_id(finding.fingerprint)
    assert all(rule.rule_id.startswith(expected_prefix) for rule in rules)
    assert all(rule.fail_closed for rule in rules)


@pytest.mark.parametrize(
    "finding_class",
    [fc for fc, meta in CLASS_TAXONOMY.items() if not meta.patchable],
)
def test_non_patchable_classes_yield_no_rules(finding_class: FindingClass) -> None:
    finding = _make_finding(finding_class)
    assert rule_for(finding, "1") == ()


@pytest.mark.parametrize("confidence", [Confidence.PROBABLE, Confidence.INCONCLUSIVE])
def test_unconfirmed_findings_yield_no_rules(confidence: Confidence) -> None:
    finding = _make_finding(FindingClass.SQLI_ERROR, confidence=confidence)
    assert rule_for(finding, "1") == ()


def test_sqli_numeric_vs_text_choice() -> None:
    finding = _make_finding(FindingClass.SQLI_ERROR)
    numeric_rules = rule_for(finding, "42")
    assert numeric_rules[0].kind == RuleKind.ALLOW_PATTERN
    assert numeric_rules[0].patterns == (r"^[0-9]{1,18}$",)

    text_rules = rule_for(finding, "alice")
    assert text_rules[0].kind == RuleKind.BLOCK_PATTERN
    assert len(text_rules[0].patterns) >= 5


def test_xss_context_adds_attribute_patterns() -> None:
    quoted = _make_finding(FindingClass.XSS_REFLECTED, context="quoted_attr")
    unquoted = _make_finding(FindingClass.XSS_REFLECTED, context="unquoted_attr")
    assert r"[\"']" in rule_for(quoted, "q")[0].patterns
    assert r"\s\w+=" in rule_for(unquoted, "q")[0].patterns


def test_generate_ruleset_is_deterministic() -> None:
    f1 = _make_finding(FindingClass.SQLI_ERROR, path="/a", param="id")
    f2 = _make_finding(FindingClass.XSS_REFLECTED, path="/b", param="q")
    surface = SurfaceMap(
        origin=Origin(scheme="http", host="127.0.0.1", port=5000),
        endpoints=(
            Endpoint(
                role="anonymous",
                method=HttpMethod.GET,
                path="/a",
                url="http://127.0.0.1:5000/a",
                parameters=(Parameter(name="id", location=ParamLocation.QUERY, default_value="1"),),
            ),
        ),
    )
    clock = FixedClock("2026-01-01T00:00:00Z")
    rs1 = generate_ruleset([f1, f2], surface, clock)
    rs2 = generate_ruleset([f2, f1], surface, clock)
    assert dumps_pretty(rs1) == dumps_pretty(rs2)
