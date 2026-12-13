from __future__ import annotations

import pytest

from flaskproof.contracts.coverage import COVERAGE_MATRIX
from flaskproof.contracts.enums import CoverageLevel, FindingClass, OwaspId
from flaskproof.scoring.mapping import build_coverage, cwe_for

_ALL_CORE_DETECTORS = (
    "sqli_error",
    "sqli_boolean",
    "xss_reflected",
    "open_redirect",
    "path_traversal",
    "csrf",
    "idor",
    "forced_browsing",
    "session_fixation",
    "cors",
    "debug_exposure",
    "security_headers",
    "cookie_flags",
    "error_leak",
)


@pytest.mark.parametrize(
    ("finding_class", "sink", "expected_cwe"),
    [
        (FindingClass.COOKIE_FLAG, "httponly", "CWE-1004"),
        (FindingClass.COOKIE_FLAG, "secure", "CWE-614"),
        (FindingClass.COOKIE_FLAG, "samesite", "CWE-1275"),
        (FindingClass.COOKIE_FLAG, "unknown", "CWE-1004"),
        (FindingClass.SQLI_ERROR, "query:id", "CWE-89"),
        (FindingClass.XSS_REFLECTED, "html_text", "CWE-79"),
        (FindingClass.SECURITY_HEADER, "content-security-policy", "CWE-693"),
        (FindingClass.ERROR_LEAK, "traceback", "CWE-209"),
    ],
)
def test_cwe_for_uses_taxonomy_and_cookie_flag_map(
    finding_class: FindingClass,
    sink: str,
    expected_cwe: str,
) -> None:
    assert cwe_for(finding_class, sink) == expected_cwe


def test_build_coverage_preserves_ten_rows_in_owasp_order() -> None:
    rows = build_coverage(_ALL_CORE_DETECTORS + ("command_echo", "xss_stored"), ())
    assert len(rows) == 10
    assert [row.owasp for row in rows] == [row.owasp for row in COVERAGE_MATRIX]
    for orig, actual in zip(COVERAGE_MATRIX, rows, strict=True):
        assert actual == orig


def test_build_coverage_moves_disabled_items_to_guided() -> None:
    rows = build_coverage(_ALL_CORE_DETECTORS, ())
    by_owasp = {row.owasp: row for row in rows}
    a05 = by_owasp[OwaspId.A05]
    assert a05.level is CoverageLevel.DETECTED
    assert "lab command echo" not in a05.detected
    assert "lab command echo (not run in this scan)" in a05.guided


def test_build_coverage_demotes_row_to_guided_when_all_detected_disabled() -> None:
    without_a07 = [det for det in _ALL_CORE_DETECTORS if det != "session_fixation"]
    rows = build_coverage(without_a07, ())
    by_owasp = {row.owasp: row for row in rows}
    a07 = by_owasp[OwaspId.A07]
    assert a07.level is CoverageLevel.GUIDED
    assert a07.detected == ()
    assert "session fixation (not run in this scan)" in a07.guided


def test_build_coverage_with_empty_detectors_demotes_all_rows() -> None:
    rows = build_coverage((), ())
    assert len(rows) == 10
    assert all(row.level is CoverageLevel.GUIDED for row in rows)
    assert all(row.detected == () for row in rows)
