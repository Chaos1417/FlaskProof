from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from flaskproof.contracts import ids
from flaskproof.contracts.coverage import COVERAGE_MATRIX
from flaskproof.contracts.enums import CoverageLevel, FindingClass, OwaspId
from flaskproof.contracts.evaluation import MANIFEST_ROW_COUNT
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.profile import Credentials
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, SafetyLimits, ScanConfig
from flaskproof.contracts.serde import dumps_canonical, from_jsonable, loads_into, to_jsonable
from flaskproof.contracts.taxonomy import (
    CLASS_TAXONOMY,
    REMEDIATION_IDS,
    SITE_WIDE_CLASSES,
)
from tests.contracts.sample_factory import contract_dataclasses, make_sample

GOLDEN = json.loads((Path(__file__).resolve().parents[1] / "data" / "cvss31_golden.json").read_text())
DATACLASSES = contract_dataclasses()


@pytest.mark.parametrize("cls", DATACLASSES, ids=lambda c: c.__name__)
def test_dataclass_is_frozen_slotted_kw_only(cls: type) -> None:
    params = cls.__dataclass_params__  # type: ignore[attr-defined]
    assert params.frozen
    assert all(f.kw_only for f in dataclasses.fields(cls))
    assert hasattr(cls, "__slots__")


@pytest.mark.parametrize("cls", DATACLASSES, ids=lambda c: c.__name__)
def test_round_trip(cls: type) -> None:
    sample = make_sample(cls)
    text = dumps_canonical(sample)
    restored = loads_into(cls, text)
    assert dumps_canonical(restored) == text


def test_unknown_and_missing_fields_rejected() -> None:
    with pytest.raises(ValueError):
        from_jsonable(Origin, {"scheme": "http", "host": "127.0.0.1", "port": 1, "extra": 1})
    with pytest.raises(KeyError):
        from_jsonable(Origin, {"scheme": "http", "host": "127.0.0.1"})
    with pytest.raises(TypeError):
        from_jsonable(Origin, {"scheme": "http", "host": "127.0.0.1", "port": True})


def test_secret_fields_never_serialized_or_repr() -> None:
    creds = Credentials(role="user_a", username="alice", password="hunter2-synthetic")
    assert "hunter2-synthetic" not in repr(creds)
    assert "password" not in to_jsonable(creds)
    result = HttpResult(request=HttpRequest(method="GET", url="http://127.0.0.1:1/"), body=b"BODY")  # type: ignore[arg-type]
    assert "BODY" not in repr(result)
    assert "body" not in to_jsonable(result)


def test_finding_json_uses_class_key() -> None:
    from flaskproof.contracts.findings import Finding

    sample = make_sample(Finding)
    payload = to_jsonable(sample)
    assert "class" in payload and "finding_class" not in payload


def test_taxonomy_covers_every_class_once() -> None:
    assert set(CLASS_TAXONOMY) == set(FindingClass)
    for info in CLASS_TAXONOMY.values():
        assert info.remediation_id in REMEDIATION_IDS
        assert info.cwe.startswith("CWE-")
        if info.cvss_vector is None:
            assert info.policy_rating is not None
        else:
            assert info.policy_rating is None
            assert "CVSS:3.1/" + info.cvss_vector in GOLDEN


def test_documented_template_scores() -> None:
    expected = {
        FindingClass.SQLI_ERROR: 7.5,
        FindingClass.XSS_REFLECTED: 6.1,
        FindingClass.PATH_TRAVERSAL: 5.3,
        FindingClass.OPEN_REDIRECT: 4.3,
        FindingClass.CSRF: 4.3,
        FindingClass.COMMAND_ECHO: 9.8,
        FindingClass.DEBUG_EXPOSED: 9.8,
        FindingClass.IDOR: 6.5,
        FindingClass.CORS_MISCONFIG: 4.3,
        FindingClass.SESSION_FIXATION: 8.1,
    }
    for fc, score in expected.items():
        vector = CLASS_TAXONOMY[fc].cvss_vector
        assert vector is not None
        assert GOLDEN["CVSS:3.1/" + vector] == score


def test_golden_is_complete() -> None:
    assert len(GOLDEN) == 2592


def test_coverage_matrix_matches_official_2025_names() -> None:
    assert [row.owasp for row in COVERAGE_MATRIX] == list(OwaspId)
    names = {row.owasp.value: row.name for row in COVERAGE_MATRIX}
    assert names["A10:2025"] == "Mishandling of Exceptional Conditions"
    assert names["A03:2025"] == "Software Supply Chain Failures"
    detected_owasp = {
        info.owasp for info in CLASS_TAXONOMY.values() if info.coverage is CoverageLevel.DETECTED
    }
    for row in COVERAGE_MATRIX:
        if row.owasp in detected_owasp:
            assert row.level is CoverageLevel.DETECTED


def test_site_wide_classes_are_policy_observations() -> None:
    for fc in SITE_WIDE_CLASSES:
        assert CLASS_TAXONOMY[fc].cvss_vector is None


def test_ids_are_stable_and_scan_independent() -> None:
    kw = {
        "finding_class": FindingClass.SQLI_ERROR,
        "method": "get",
        "path": "/item",
        "param": "id",
        "sink": "query",
    }
    fp_a = ids.compute_fingerprint(**kw)
    assert fp_a == ids.compute_fingerprint(**kw)
    assert ids.compute_finding_id(scan_id="s1", **kw) != ids.compute_finding_id(scan_id="s2", **kw)
    assert fp_a == ids.compute_fingerprint(**{**kw, "method": "GET"})
    assert ids.compute_patch_id(fp_a) == "vp_" + fp_a[:12]


def test_path_shape_collapses_ids() -> None:
    assert ids.path_shape("/orders/17") == "/orders/{n}"
    assert ids.path_shape("/orders/17/items/3") == "/orders/{n}/items/{n}"
    assert ids.path_shape("/") == "/"
    assert ids.path_shape("/u/123e4567-e89b-12d3-a456-426614174000") == "/u/{uuid}"


def test_limits_and_budget_plan() -> None:
    assert BudgetPlan().total == HARD_LIMITS.max_requests
    loose = SafetyLimits(max_requests=5000, requests_per_second=50.0, max_depth=2)
    clamped = loose.clamp_to(HARD_LIMITS)
    assert clamped.max_requests == 1000 and clamped.requests_per_second == 5.0 and clamped.max_depth == 2


def test_origin_formats_ipv6() -> None:
    assert Origin(scheme="http", host="::1", port=5000).base_url == "http://[::1]:5000"
    assert Origin(scheme="http", host="127.0.0.1", port=5000).netloc == "127.0.0.1:5000"


def test_scan_config_round_trip_defaults() -> None:
    cfg = ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=5000))
    assert loads_into(ScanConfig, dumps_canonical(cfg)) == cfg
    assert MANIFEST_ROW_COUNT == 28
