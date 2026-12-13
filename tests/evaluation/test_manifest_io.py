from __future__ import annotations

import hashlib
from pathlib import Path

from flaskproof.contracts.enums import CoverageLevel, FindingClass, HardenedStatus, HttpMethod, Tier
from flaskproof.contracts.evaluation import GroundTruthEntry, GroundTruthManifest
from flaskproof.contracts.serde import dumps_pretty
from flaskproof.evaluation.manifest_io import find_entry, load_manifest, manifest_sha256, sorted_entries

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = PROJECT_ROOT / "lab" / "manifest" / "ground_truth_v1.json"


def _entry() -> GroundTruthEntry:
    return GroundTruthEntry(
        entry_id="GT-01",
        finding_class=FindingClass.SQLI_ERROR,
        match_family="sqli",
        method=HttpMethod.GET,
        path="/item",
        param="id",
        sink="query:numeric",
        owasp="A05:2025",
        cwe="CWE-89",
        coverage=CoverageLevel.DETECTED,
        tier=Tier.CORE,
        hardened_status=HardenedStatus.FIXED,
        evidence_hint="synthetic hint",
    )


def test_loads_project_manifest() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    assert manifest.lab_name == "flaskproof-lab"
    assert len(manifest.entries) == 28


def test_manifest_version_is_a_release_or_draft_label() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    assert manifest.version in {"1", "1-draft"}


def test_sha256_matches_raw_bytes() -> None:
    expected = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
    assert manifest_sha256(MANIFEST_PATH) == expected


def test_round_trip_through_temp_file(tmp_path: Path) -> None:
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=(_entry(),))
    path = tmp_path / "manifest.json"
    path.write_text(dumps_pretty(manifest), encoding="utf-8", newline="\n")
    loaded = load_manifest(path)
    assert loaded == manifest
    assert manifest_sha256(path) == hashlib.sha256(path.read_bytes()).hexdigest()


def test_find_entry_returns_none_for_unknown_id() -> None:
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=(_entry(),))
    assert find_entry(manifest, "GT-01") == _entry()
    assert find_entry(manifest, "GT-99") is None


def test_sorted_entries_orders_by_entry_id() -> None:
    first = _entry()
    second = GroundTruthEntry(
        entry_id="GT-02",
        finding_class=FindingClass.SQLI_BOOLEAN,
        match_family="sqli",
        method=HttpMethod.GET,
        path="/products",
        param="category",
        sink="query:single_quote",
        owasp="A05:2025",
        cwe="CWE-89",
        coverage=CoverageLevel.DETECTED,
        tier=Tier.CORE,
        hardened_status=HardenedStatus.FIXED,
        evidence_hint="synthetic hint",
    )
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=(second, first))
    assert [entry.entry_id for entry in sorted_entries(manifest)] == ["GT-01", "GT-02"]