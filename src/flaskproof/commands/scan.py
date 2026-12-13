from __future__ import annotations

import argparse
from pathlib import Path

from flaskproof.accessory.normalize import collect_section, write_accessory_section
from flaskproof.contracts.enums import ExitCode, ScanStatus
from flaskproof.contracts.profile import Credentials
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, SafetyLimits
from flaskproof.core.canary import RandomCanaryFactory
from flaskproof.core.clock import SystemClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.errors import ScanAborted, ScopeConfigError
from flaskproof.core.logs import emit
from flaskproof.core.profile_io import load_profile
from flaskproof.core.urlcanon import parse_target
from flaskproof.pipeline.persistence import write_scan_result
from flaskproof.pipeline.runner import ScanRunner

ROOT = Path(__file__).resolve().parents[3]


def add_scan_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser("scan", help="scan an authorized local lab")
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--auth-file")
    parser.add_argument("--out", default="reports/out")
    parser.add_argument("--authenticated", action="store_true")
    parser.add_argument("--include-stretch", action="store_true")
    parser.add_argument("--detectors", default="")
    parser.add_argument("--max-depth", type=int)
    parser.add_argument("--max-urls", type=int)
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--rps", type=float)
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--accessory", action="store_true")
    parser.add_argument("--source-dir")
    parser.add_argument("--ca-file")
    parser.add_argument("--raw-evidence", action="store_true")


def _limits(args: argparse.Namespace) -> SafetyLimits:
    current = SafetyLimits(
        max_depth=args.max_depth if args.max_depth is not None else HARD_LIMITS.max_depth,
        max_urls=args.max_urls if args.max_urls is not None else HARD_LIMITS.max_urls,
        max_requests=args.max_requests if args.max_requests is not None else HARD_LIMITS.max_requests,
        requests_per_second=args.rps if args.rps is not None else HARD_LIMITS.requests_per_second,
        timeout_seconds=args.timeout if args.timeout is not None else HARD_LIMITS.timeout_seconds,
    )
    return current.clamp_to(HARD_LIMITS)


def run_scan(args: argparse.Namespace) -> int:
    try:
        origin = parse_target(args.target)
        if not args.profile:
            raise ScopeConfigError("profile file is required")
        profile = load_profile(args.profile)
        limits = _limits(args)
        enabled = tuple(part.strip() for part in args.detectors.split(",") if part.strip())
        from flaskproof.contracts.scope import ScanConfig

        config = ScanConfig(
            target=origin,
            limits=limits,
            budget_plan=BudgetPlan(),
            output_dir=args.out,
            profile_path=args.profile,
            auth_file=args.auth_file,
            enabled_detectors=enabled,
            include_stretch=args.include_stretch,
            authenticated=args.authenticated,
            raw_evidence=args.raw_evidence,
            accessory=args.accessory,
            source_dir=args.source_dir,
            ca_file=args.ca_file,
        )
        credentials: tuple[Credentials, ...] = ()
        if args.authenticated:
            if not args.auth_file:
                raise ScopeConfigError("auth file is required for authenticated scan")
            credentials = AuthFileCredentialSource().load(profile, args.auth_file)
        clock = SystemClock()
        canaries = RandomCanaryFactory()
        runner = ScanRunner(config, profile, credentials, clock=clock, canaries=canaries)
        result = runner.run()
        write_scan_result(result, args.out)
        if args.accessory and args.source_dir:
            write_accessory_section(collect_section(ROOT, args.source_dir), Path(args.out))
        confirm_count = sum(1 for finding in result.findings if finding.confidence.value.startswith("confirmed"))
        emit(
            f"FlaskProof: {confirm_count} confirmed finding(s), "
            f"{result.stats.requests_sent} requests, status={result.status.value}"
        )
        if result.status is ScanStatus.ABORTED_SCOPE_FAILURE:
            return int(ExitCode.SCOPE_ABORT)
        if result.status is ScanStatus.ABORTED_TRANSPORT_FAILURE:
            return int(ExitCode.TRANSPORT_ABORT)
        return int(ExitCode.OK)
    except ScopeConfigError:
        return int(ExitCode.SCOPE_ABORT)
    except ScanAborted as exc:
        if exc.status is ScanStatus.ABORTED_SCOPE_FAILURE:
            return int(ExitCode.SCOPE_ABORT)
        return int(ExitCode.TRANSPORT_ABORT)
