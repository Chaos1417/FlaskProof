from __future__ import annotations

from flaskproof.contracts.enums import CaseKind, Confidence, FindingClass, HttpMethod, ParamLocation
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint
from flaskproof.contracts.profile import BenignInput, TargetProfile
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.defense.benign import benign_cases


def _finding(param: str = "q") -> Finding:
    fp = compute_fingerprint(
        finding_class=FindingClass.SQLI_ERROR,
        method="GET",
        path="/search",
        param=param,
        sink="",
    )
    meta = CLASS_TAXONOMY[FindingClass.SQLI_ERROR]
    return Finding(
        id=compute_finding_id(
            scan_id="scan-1",
            finding_class=FindingClass.SQLI_ERROR,
            method="GET",
            path="/search",
            param=param,
            sink="",
        ),
        fingerprint=fp,
        finding_class=FindingClass.SQLI_ERROR,
        title=meta.title,
        cwe=meta.cwe,
        owasp=meta.owasp,
        url="http://127.0.0.1:5000/search",
        method="GET",
        path="/search",
        param=param,
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(),
        remediation_id=meta.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def _profile() -> TargetProfile:
    return TargetProfile(
        name="lab",
        benign_inputs=(BenignInput(param="q", values=("flask",)),),
    )


def test_text_param_includes_tricky_cases() -> None:
    endpoint = Endpoint(
        role="anonymous",
        method=HttpMethod.GET,
        path="/search",
        url="http://127.0.0.1:5000/search",
        parameters=(Parameter(name="q", location=ParamLocation.QUERY, default_value="hello"),),
    )
    cases = benign_cases(_finding("q"), endpoint, _profile())
    tricky = [c for c in cases if c.kind == CaseKind.BENIGN_TRICKY]
    normal = [c for c in cases if c.kind == CaseKind.BENIGN]
    assert len(tricky) == 4
    assert len(normal) == 4


def test_numeric_param_excludes_tricky_cases() -> None:
    endpoint = Endpoint(
        role="anonymous",
        method=HttpMethod.GET,
        path="/search",
        url="http://127.0.0.1:5000/search",
        parameters=(Parameter(name="q", location=ParamLocation.QUERY, default_value="10"),),
    )
    cases = benign_cases(_finding("q"), endpoint, _profile())
    tricky = [c for c in cases if c.kind == CaseKind.BENIGN_TRICKY]
    normal = [c for c in cases if c.kind == CaseKind.BENIGN]
    assert tricky == []
    assert any(c.query == (("q", "42"),) for c in normal)
