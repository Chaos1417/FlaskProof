from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path

from flaskproof.contracts.enums import FindingClass, Tier
from flaskproof.contracts.evaluation import MANIFEST_ROW_COUNT, GroundTruthManifest
from flaskproof.contracts.serde import loads_into
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY, COOKIE_CWE_BY_FLAG, match_key

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "lab" / "manifest" / "ground_truth_v1.json"
DIGEST_PATH = MANIFEST_PATH.with_suffix(".sha256")


def load() -> GroundTruthManifest:
    return loads_into(GroundTruthManifest, MANIFEST_PATH.read_text(encoding="utf-8"))


def test_manifest_has_exactly_28_unique_rows() -> None:
    manifest = load()
    assert len(manifest.entries) == MANIFEST_ROW_COUNT
    assert len({e.entry_id for e in manifest.entries}) == MANIFEST_ROW_COUNT
    keys = {
        match_key(
            finding_class=e.finding_class, method=e.method.value, path=e.path, param=e.param, sink=e.sink
        )
        for e in manifest.entries
    }
    assert len(keys) == MANIFEST_ROW_COUNT


def test_manifest_class_counts_match_proposal() -> None:
    counts = Counter(e.finding_class for e in load().entries)
    sqli = counts[FindingClass.SQLI_ERROR] + counts[FindingClass.SQLI_BOOLEAN]
    xss = counts[FindingClass.XSS_REFLECTED] + counts[FindingClass.XSS_STORED]
    assert sqli == 6 and xss == 4
    expected = {
        FindingClass.PATH_TRAVERSAL: 2,
        FindingClass.OPEN_REDIRECT: 2,
        FindingClass.COMMAND_ECHO: 1,
        FindingClass.CSRF: 2,
        FindingClass.IDOR: 2,
        FindingClass.FORCED_BROWSING: 1,
        FindingClass.SECURITY_HEADER: 2,
        FindingClass.COOKIE_FLAG: 2,
        FindingClass.CORS_MISCONFIG: 1,
        FindingClass.DEBUG_EXPOSED: 1,
        FindingClass.SESSION_FIXATION: 1,
        FindingClass.ERROR_LEAK: 1,
    }
    for fc, n in expected.items():
        assert counts[fc] == n, fc


def test_manifest_agrees_with_taxonomy() -> None:
    for entry in load().entries:
        info = CLASS_TAXONOMY[entry.finding_class]
        assert entry.owasp == info.owasp.value
        assert entry.match_family == info.match_family
        assert entry.tier is info.tier
        expected_cwe = COOKIE_CWE_BY_FLAG[entry.sink] if entry.finding_class is FindingClass.COOKIE_FLAG else info.cwe
        assert entry.cwe == expected_cwe


def test_stretch_rows_are_exactly_stored_xss_and_command_echo() -> None:
    stretch = {e.finding_class for e in load().entries if e.tier is Tier.STRETCH}
    assert stretch == {FindingClass.XSS_STORED, FindingClass.COMMAND_ECHO}


def test_frozen_manifest_matches_digest_when_present() -> None:
    if not DIGEST_PATH.exists():
        return
    recorded = DIGEST_PATH.read_text(encoding="utf-8").strip()
    assert recorded == hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
