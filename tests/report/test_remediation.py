from __future__ import annotations

import pytest

from flaskproof.contracts.enums import Confidence, FindingClass
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY, REMEDIATION_IDS
from flaskproof.report.remediation import RemediationLibrary


def test_remediation_library_covers_all_14_ids_and_taxonomy() -> None:
    lib = RemediationLibrary()
    for rid in REMEDIATION_IDS:
        snippet = lib.get(rid)
        assert snippet.remediation_id == rid
        assert snippet.title
        assert snippet.explanation
        assert len(snippet.vulnerable_snippet.splitlines()) <= 12
        assert len(snippet.fixed_snippet.splitlines()) <= 12
        assert len(snippet.references) >= 1
    for info in CLASS_TAXONOMY.values():
        assert lib.get(info.remediation_id).remediation_id == info.remediation_id


def test_remediation_library_unknown_id_raises_key_error() -> None:
    lib = RemediationLibrary()
    with pytest.raises(KeyError):
        lib.get("nonexistent_remediation_id")


def test_remediation_library_for_findings_unique_and_sorted() -> None:
    lib = RemediationLibrary()
    f1 = Finding(
        id="id1",
        fingerprint="fp1",
        finding_class=FindingClass.XSS_REFLECTED,
        title="XSS",
        cwe="CWE-79",
        owasp="A05:2025",
        url="http://127.0.0.1:5000/search",
        method="GET",
        path="/search",
        param="q",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_UNSAFE_CONTEXT,
        evidence=Evidence(),
        remediation_id="flask_xss_autoescape",
        scan_id="s1",
        timestamp="2026-01-01T00:00:00Z",
    )
    f2 = Finding(
        id="id2",
        fingerprint="fp2",
        finding_class=FindingClass.SQLI_ERROR,
        title="SQLi",
        cwe="CWE-89",
        owasp="A05:2025",
        url="http://127.0.0.1:5000/item",
        method="GET",
        path="/item",
        param="id",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(),
        remediation_id="flask_sqli_parameterize",
        scan_id="s1",
        timestamp="2026-01-01T00:00:00Z",
    )
    result = lib.for_findings([f1, f2, f1])
    assert [s.remediation_id for s in result] == [
        "flask_sqli_parameterize",
        "flask_xss_autoescape",
    ]
