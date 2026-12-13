from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from lab.launcher import LabLauncher

from flaskproof.contracts.defense import RetestResult
from flaskproof.contracts.http import HttpResult
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import RETEST_FILE, RULESET_FILE, ScanConfig
from flaskproof.contracts.serde import dumps_pretty, loads_into
from flaskproof.contracts.surface import SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import RandomCanaryFactory
from flaskproof.core.clock import SystemClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.defense.benign import benign_cases
from flaskproof.defense.diff import diff_scans
from flaskproof.defense.retest import retest_finding
from flaskproof.defense.rulegen import generate_ruleset
from flaskproof.defense.variants import attack_cases
from flaskproof.oracle.similarity import similarity
from flaskproof.pipeline.runner import ScanRunner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="flaskproof retest")
    parser.add_argument("--scan-result", type=Path, required=True)
    parser.add_argument("--twin", default="vulnerable")
    parser.add_argument("--out", type=Path, required=True)
    return parser


def _make_transport(config: ScanConfig, profile: TargetProfile, clock: SystemClock) -> GuardedTransport:
    redactor = SecretRedactor()
    guard = ScopeGuard(config.target, config.path_prefix, profile)
    bucket = TokenBucket(config.limits.requests_per_second, clock)
    budget = BudgetTracker(config.limits, config.budget_plan, clock)
    jar = CookieJar()
    return GuardedTransport(config.target, guard, budget, bucket, jar, redactor, clock, config.limits)


def _response_similarity(left: HttpResult, right: HttpResult) -> float:
    return similarity(
        left.body.decode("utf-8", errors="replace"),
        right.body.decode("utf-8", errors="replace"),
    )


def run_retest(
    scan_result_path: Path,
    twin: str,
    out_dir: Path,
) -> tuple[Path, Path, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    before_scan = loads_into(ScanResult, scan_result_path.read_text(encoding="utf-8"))
    clock = SystemClock()
    ruleset = generate_ruleset(before_scan.findings, SurfaceMap(origin=before_scan.target), clock)
    ruleset_path = out_dir / RULESET_FILE
    ruleset_path.write_text(dumps_pretty(ruleset), encoding="utf-8", newline="\n")

    launcher = LabLauncher()
    unpatched = launcher.start(profile_name=twin, rules=None)
    patched = launcher.start(profile_name=twin, rules=ruleset)
    try:
        profile = loads_into(
            TargetProfile,
            Path(unpatched.profile_path).read_text(encoding="utf-8"),
        )
        unpatched_cfg = ScanConfig(target=unpatched.origin, profile_path=unpatched.profile_path)
        patched_cfg = ScanConfig(target=patched.origin, profile_path=patched.profile_path)
        unpatched_transport = _make_transport(unpatched_cfg, profile, clock)
        patched_transport = _make_transport(patched_cfg, profile, clock)

        results: list[RetestResult] = []
        for finding in before_scan.findings:
            rule_ids = tuple(
                rule.rule_id
                for rule in ruleset.rules
                if rule.finding_fingerprint == finding.fingerprint
            )
            payloads = (finding.evidence.canary,) if finding.evidence.canary else ()
            cases = attack_cases(finding, payloads) + benign_cases(finding, None, profile)
            results.append(
                retest_finding(
                    finding,
                    rule_ids,
                    patched_transport,
                    unpatched_transport,
                    cases,
                    _response_similarity,
                    patched_origin=patched.origin,
                    unpatched_origin=unpatched.origin,
                )
            )

        retest_path = out_dir / RETEST_FILE
        retest_path.write_text(dumps_pretty(tuple(results)), encoding="utf-8", newline="\n")

        credentials = AuthFileCredentialSource().load(profile, patched.auth_file)
        after_scan = ScanRunner(
            patched_cfg,
            profile,
            credentials,
            clock=clock,
            canaries=RandomCanaryFactory(),
        ).run()
        diff = diff_scans(before_scan, after_scan)
        return ruleset_path, retest_path, diff.resolved, diff.remaining, diff.introduced
    finally:
        unpatched.stop()
        patched.stop()


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ruleset_path, retest_path, resolved, remaining, introduced = run_retest(
        args.scan_result,
        args.twin,
        args.out,
    )
    print(
        f"retest complete: ruleset={ruleset_path} results={retest_path} "
        f"resolved={len(resolved)} remaining={len(remaining)} introduced={len(introduced)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
