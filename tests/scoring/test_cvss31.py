from __future__ import annotations

import json
from pathlib import Path

import pytest

from flaskproof.contracts.enums import FindingClass, Severity
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.scoring.cvss31 import base_score, format_vector, parse_vector, roundup, severity

_GOLDEN_PATH = Path(__file__).resolve().parents[1] / "data" / "cvss31_golden.json"


def test_cvss31_matches_all_2592_golden_vectors() -> None:
    golden: dict[str, float] = json.loads(_GOLDEN_PATH.read_text(encoding="utf-8"))
    assert len(golden) == 2592
    for vector, expected_score in golden.items():
        metrics = parse_vector(vector)
        assert format_vector(metrics) == vector
        assert base_score(metrics) == expected_score


@pytest.mark.parametrize(
    "bad_vector",
    [
        "",
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:U",
        "CVSS:3.1/av:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/AN",
    ],
)
def test_parse_vector_rejects_invalid(bad_vector: str) -> None:
    with pytest.raises(ValueError):
        parse_vector(bad_vector)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (4.0, 4.0),
        (4.00001, 4.1),
        (3.0000000000000004, 3.0),
        (0.0, 0.0),
        (9.99, 10.0),
    ],
)
def test_roundup_edge_cases(value: float, expected: float) -> None:
    assert roundup(value) == expected


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, Severity.NONE),
        (0.1, Severity.LOW),
        (3.9, Severity.LOW),
        (4.0, Severity.MEDIUM),
        (6.9, Severity.MEDIUM),
        (7.0, Severity.HIGH),
        (8.9, Severity.HIGH),
        (9.0, Severity.CRITICAL),
        (10.0, Severity.CRITICAL),
    ],
)
def test_severity_boundaries(score: float, expected: Severity) -> None:
    assert severity(score) is expected


@pytest.mark.parametrize(
    ("finding_class", "expected_score"),
    [
        (FindingClass.SQLI_ERROR, 7.5),
        (FindingClass.SQLI_BOOLEAN, 7.5),
        (FindingClass.SQLI_TIME, 7.5),
        (FindingClass.XSS_REFLECTED, 6.1),
        (FindingClass.XSS_STORED, 6.1),
        (FindingClass.PATH_TRAVERSAL, 5.3),
        (FindingClass.OPEN_REDIRECT, 4.3),
        (FindingClass.CSRF, 4.3),
        (FindingClass.CORS_MISCONFIG, 4.3),
        (FindingClass.COMMAND_ECHO, 9.8),
        (FindingClass.DEBUG_EXPOSED, 9.8),
        (FindingClass.IDOR, 6.5),
        (FindingClass.FORCED_BROWSING, 6.5),
        (FindingClass.SESSION_FIXATION, 8.1),
    ],
)
def test_documented_taxonomy_template_scores(finding_class: FindingClass, expected_score: float) -> None:
    raw_vec = CLASS_TAXONOMY[finding_class].cvss_vector
    assert raw_vec is not None
    score = base_score(parse_vector(f"CVSS:3.1/{raw_vec}"))
    assert score == expected_score
