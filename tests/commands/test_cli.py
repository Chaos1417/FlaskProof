from __future__ import annotations

import argparse

from flaskproof.cli import build_parser, main
from flaskproof.commands.scan import _limits
from flaskproof.contracts.enums import ExitCode


def test_scan_parser_accepts_limits() -> None:
    parser = build_parser()
    args = parser.parse_args([
        "scan", "--target", "http://127.0.0.1:1234", "--profile", "profile.json",
        "--max-depth", "2", "--max-requests", "50", "--rps", "2",
    ])
    assert args.command == "scan"
    assert args.max_depth == 2
    assert args.max_requests == 50


def test_limit_clamping() -> None:
    args = argparse.Namespace(max_depth=99, max_urls=99, max_requests=9999, rps=99.0, timeout=99.0)
    limits = _limits(args)
    assert limits.max_depth == 5
    assert limits.max_urls == 99
    assert limits.max_requests == 1000
    assert limits.requests_per_second == 5.0
    assert limits.timeout_seconds == 5.0


def test_scope_failure_exit_code() -> None:
    exit_code = main(["scan", "--target", "http://localhost:1234", "--profile", "missing.json"])
    assert exit_code == int(ExitCode.SCOPE_ABORT)
