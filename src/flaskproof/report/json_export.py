from __future__ import annotations

from pathlib import Path

from flaskproof.contracts.report import ScanReport
from flaskproof.contracts.serde import dumps_pretty, loads_into


def write_report_json(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = dumps_pretty(report) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def read_report_json(path: Path) -> ScanReport:
    text = path.read_text(encoding="utf-8")
    return loads_into(ScanReport, text)
