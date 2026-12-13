from __future__ import annotations

import argparse
import platform
from collections.abc import Sequence
from pathlib import Path

from flaskproof.contracts.enums import ExitCode
from flaskproof.contracts.evaluation import REPRODUCIBILITY_RUNS, EvaluationReport
from flaskproof.contracts.protocols import RunningTarget
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import EVALUATION_FILE, ScanConfig
from flaskproof.contracts.serde import dumps_pretty
from flaskproof.core.canary import RandomCanaryFactory
from flaskproof.core.clock import SystemClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.logs import emit
from flaskproof.core.profile_io import load_profile
from flaskproof.evaluation.harness import run_evaluation
from flaskproof.evaluation.repro import ScanFn
from flaskproof.pipeline.runner import ScanRunner

MANIFEST_PATH = Path(__file__).resolve().parents[3] / "lab" / "manifest" / "ground_truth_v1.json"


def add_evaluate_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser("evaluate", help="measure the scanner against the frozen manifest")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=REPRODUCIBILITY_RUNS)
    parser.add_argument("--include-stretch", action="store_true")
    parser.add_argument("--zap-json", type=Path, default=None)
    parser.add_argument("--skip-repro", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="flaskproof evaluate")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=REPRODUCIBILITY_RUNS)
    parser.add_argument("--include-stretch", action="store_true")
    parser.add_argument("--zap-json", type=Path, default=None)
    parser.add_argument("--skip-repro", action="store_true")
    return parser


def hardware_note() -> str:
    return f"{platform.platform()}; {platform.machine()}; Python {platform.python_version()}"


def make_scan_fn() -> ScanFn:
    def scan(target: RunningTarget, config: ScanConfig) -> ScanResult:
        profile = load_profile(target.profile_path)
        credentials = AuthFileCredentialSource().load(profile, target.auth_file)
        return ScanRunner(
            config,
            profile,
            credentials,
            clock=SystemClock(),
            canaries=RandomCanaryFactory(),
        ).run()

    return scan


def run_evaluation_command(
    out_dir: Path,
    *,
    runs: int,
    include_stretch: bool,
    zap_json: Path | None,
) -> tuple[Path, EvaluationReport]:
    from lab.launcher import LabLauncher

    report = run_evaluation(
        LabLauncher(),
        make_scan_fn(),
        MANIFEST_PATH,
        include_stretch=include_stretch,
        runs=runs,
        zap_json=zap_json,
        hardware_note=hardware_note(),
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / EVALUATION_FILE
    path.write_text(dumps_pretty(report), encoding="utf-8", newline="\n")
    return path, report


def _summarize(path: Path, report: EvaluationReport) -> str:
    failed = [criterion.name for criterion in report.criteria if not criterion.passed]
    passed = len(report.criteria) - len(failed)
    detail = ", ".join(failed) if failed else "none"
    return (
        f"evaluation written to {path}: {passed}/{len(report.criteria)} criteria passed; "
        f"failed: {detail}"
    )


def execute(args: argparse.Namespace) -> int:
    runs = 0 if args.skip_repro else max(args.runs, 0)
    path, report = run_evaluation_command(
        args.out,
        runs=runs,
        include_stretch=args.include_stretch,
        zap_json=args.zap_json,
    )
    emit(_summarize(path, report))
    return int(ExitCode.OK if report.all_passed else ExitCode.CRITERIA_FAILED)


def main(argv: Sequence[str] | None = None) -> int:
    return execute(build_parser().parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())