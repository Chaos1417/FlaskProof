from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from flaskproof.contracts.defense import RetestResult
from flaskproof.contracts.report import AccessorySection, ScanResult
from flaskproof.contracts.scope import REPORT_JSON_FILE, REPORT_PDF_FILE
from flaskproof.contracts.serde import loads_into
from flaskproof.report.builder import build_report
from flaskproof.report.json_export import write_report_json
from flaskproof.report.pdf_export import write_report_pdf
from flaskproof.scoring.mapping import build_coverage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="flaskproof report")
    parser.add_argument("--scan-result", type=Path, required=True)
    parser.add_argument("--retest", type=Path, default=None)
    parser.add_argument("--accessory", type=Path, default=None)
    parser.add_argument("--out", type=Path, required=True)
    return parser


def run_report(
    scan_result_path: Path,
    out_dir: Path,
    *,
    retest_path: Path | None = None,
    accessory_path: Path | None = None,
) -> tuple[Path, Path]:
    scan = loads_into(ScanResult, scan_result_path.read_text(encoding="utf-8"))
    retests: tuple[RetestResult, ...] = ()
    if retest_path is not None:
        retests = loads_into(tuple[RetestResult, ...], retest_path.read_text(encoding="utf-8"))
    accessory: AccessorySection | None = None
    if accessory_path is not None:
        accessory = loads_into(AccessorySection, accessory_path.read_text(encoding="utf-8"))
    coverage = build_coverage(scan.enabled_detectors)
    report = build_report(scan, retests=retests, accessory=accessory, coverage=coverage)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / REPORT_JSON_FILE
    pdf_path = out_dir / REPORT_PDF_FILE
    write_report_json(report, json_path)
    write_report_pdf(report, pdf_path)
    return json_path, pdf_path


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    run_report(
        args.scan_result,
        args.out,
        retest_path=args.retest,
        accessory_path=args.accessory,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
