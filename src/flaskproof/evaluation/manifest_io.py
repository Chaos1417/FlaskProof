from __future__ import annotations

import hashlib
from pathlib import Path

from flaskproof.contracts.evaluation import GroundTruthEntry, GroundTruthManifest
from flaskproof.contracts.serde import loads_into

MANIFEST_FILE_NAME = "ground_truth_v1.json"


def load_manifest(path: Path | str) -> GroundTruthManifest:
    text = Path(path).read_text(encoding="utf-8")
    return loads_into(GroundTruthManifest, text)


def manifest_sha256(path: Path | str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sorted_entries(manifest: GroundTruthManifest) -> tuple[GroundTruthEntry, ...]:
    return tuple(sorted(manifest.entries, key=lambda entry: entry.entry_id))


def find_entry(manifest: GroundTruthManifest, entry_id: str) -> GroundTruthEntry | None:
    for entry in manifest.entries:
        if entry.entry_id == entry_id:
            return entry
    return None