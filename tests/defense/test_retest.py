from __future__ import annotations

import http.client
from urllib.parse import urlencode

import pytest
from lab.launcher import LabLauncher

from flaskproof.contracts.defense import RETEST_LIMITATION, CaseOutcome, RetestCase
from flaskproof.contracts.enums import CaseKind, Confidence, FindingClass, HttpMethod, MitigationStatus
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint
from flaskproof.contracts.scope import Origin
from flaskproof.contracts.surface import SurfaceMap
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.core.clock import FixedClock
from flaskproof.defense.retest import classify, retest_finding
from flaskproof.defense.rulegen import generate_ruleset
from flaskproof.defense.variants import attack_cases


class _LoopbackHttpTransport:
    def __init__(self, origin: Origin) -> None:
        self._origin = origin

    def send(self, request: HttpRequest) -> HttpResult:
        conn = http.client.HTTPConnection(self._origin.host, self._origin.port, timeout=5)
        try:
            path = request.url.split(f"{self._origin.host}:{self._origin.port}", 1)[-1]
            if request.query:
                path = f"{path}?{urlencode(request.query)}"
            body = urlencode(request.form).encode("utf-8") if request.form else None
            headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
            conn.request(request.method.value, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return HttpResult(
                request=request,
                status=resp.status,
                headers=tuple((k, v) for k, v in resp.getheaders()),
                body=data,
            )
        finally:
            conn.close()


def _outcome(kind: CaseKind, *, blocked: bool = False, passed: bool = True) -> CaseOutcome:
    return CaseOutcome(case_id="c1", kind=kind, status=200, blocked=blocked, passed=passed)


def _sqli_finding(path: str = "/items", param: str = "id") -> Finding:
    fp = compute_fingerprint(
        finding_class=FindingClass.SQLI_ERROR,
        method="GET",
        path=path,
        param=param,
        sink="",
    )
    meta = CLASS_TAXONOMY[FindingClass.SQLI_ERROR]
    return Finding(
        id=compute_finding_id(
            scan_id="scan-1",
            finding_class=FindingClass.SQLI_ERROR,
            method="GET",
            path=path,
            param=param,
            sink="",
        ),
        fingerprint=fp,
        finding_class=FindingClass.SQLI_ERROR,
        title=meta.title,
        cwe=meta.cwe,
        owasp=meta.owasp,
        url=f"http://127.0.0.1:5000{path}",
        method="GET",
        path=path,
        param=param,
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(),
        remediation_id=meta.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


@pytest.mark.parametrize(
    ("attacks", "benign", "tricky", "expected"),
    [
        (
            [_outcome(CaseKind.ATTACK_ORIGINAL, blocked=True)],
            [_outcome(CaseKind.BENIGN, passed=False)],
            [_outcome(CaseKind.BENIGN_TRICKY, passed=True)],
            MitigationStatus.REGRESSION,
        ),
        (
            [_outcome(CaseKind.ATTACK_ORIGINAL, blocked=True)],
            [_outcome(CaseKind.BENIGN, passed=True)],
            [_outcome(CaseKind.BENIGN_TRICKY, passed=True)],
            MitigationStatus.MITIGATED_FOR_TESTED_CASES,
        ),
        (
            [
                _outcome(CaseKind.ATTACK_ORIGINAL, blocked=True),
                _outcome(CaseKind.ATTACK_VARIANT, blocked=False),
            ],
            [_outcome(CaseKind.BENIGN, passed=True)],
            [_outcome(CaseKind.BENIGN_TRICKY, passed=True)],
            MitigationStatus.PARTIAL,
        ),
        (
            [_outcome(CaseKind.ATTACK_ORIGINAL, blocked=True)],
            [_outcome(CaseKind.BENIGN, passed=True)],
            [_outcome(CaseKind.BENIGN_TRICKY, passed=False)],
            MitigationStatus.PARTIAL,
        ),
        (
            [_outcome(CaseKind.ATTACK_ORIGINAL, blocked=False)],
            [_outcome(CaseKind.BENIGN, passed=True)],
            [_outcome(CaseKind.BENIGN_TRICKY, passed=True)],
            MitigationStatus.NOT_MITIGATED,
        ),
    ],
)
def test_classify_truth_table(
    attacks: list[CaseOutcome],
    benign: list[CaseOutcome],
    tricky: list[CaseOutcome],
    expected: MitigationStatus,
) -> None:
    assert classify(attacks, benign, tricky) == expected


def test_retest_finding_not_applicable_without_rules() -> None:
    finding = _sqli_finding()
    dummy = _LoopbackHttpTransport(Origin(scheme="http", host="127.0.0.1", port=5000))
    result = retest_finding(finding, (), dummy, dummy, (), lambda _a, _b: 1.0)
    assert result.status == MitigationStatus.NOT_APPLICABLE
    assert result.virtual_patch_id is None
    assert result.limitation == RETEST_LIMITATION


def test_lab_backed_retest_blocks_attack_and_keeps_benign() -> None:
    finding = _sqli_finding(path="/search", param="q")
    surface = SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=5000))
    ruleset = generate_ruleset([finding], surface, FixedClock("2026-01-01T00:00:00Z"))
    rule_ids = tuple(r.rule_id for r in ruleset.rules)

    launcher = LabLauncher()
    unpatched = launcher.start(profile_name="vulnerable", rules=None)
    patched = launcher.start(profile_name="vulnerable", rules=ruleset)
    try:
        cases = list(attack_cases(finding, ["' OR 1=1"]))
        cases.append(
            RetestCase(
                case_id="benign-1",
                kind=CaseKind.BENIGN,
                label="normal_search",
                method=HttpMethod.GET,
                path="/search",
                query=(("q", "flask"),),
            )
        )
        result = retest_finding(
            finding,
            rule_ids,
            _LoopbackHttpTransport(patched.origin),
            _LoopbackHttpTransport(unpatched.origin),
            cases,
            lambda a, b: 1.0 if a.body == b.body else 0.0,
            patched_origin=patched.origin,
            unpatched_origin=unpatched.origin,
        )
        assert result.attack_blocked >= 1
        assert result.benign_passed == 1
        assert result.status in (MitigationStatus.MITIGATED_FOR_TESTED_CASES, MitigationStatus.PARTIAL)
        assert result.limitation == RETEST_LIMITATION
    finally:
        unpatched.stop()
        patched.stop()
