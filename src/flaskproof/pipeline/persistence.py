from __future__ import annotations

from pathlib import Path

from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import SCAN_RESULT_FILE
from flaskproof.contracts.serde import dumps_pretty, loads_into


def write_scan_result(result: ScanResult, directory: Path | str) -> Path:
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    path = target / SCAN_RESULT_FILE
    path.write_text(dumps_pretty(result), encoding="utf-8", newline="\n")
    return path


def read_scan_result(path: Path | str) -> ScanResult:
    text = Path(path).read_text(encoding="utf-8")
    return loads_into(ScanResult, text)
