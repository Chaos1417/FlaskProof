from __future__ import annotations

import argparse
from collections.abc import Sequence

from flaskproof.commands.evaluate import add_evaluate_parser
from flaskproof.commands.scan import add_scan_parser, run_scan
from flaskproof.contracts.enums import ExitCode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="flaskproof")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_scan_parser(subparsers)
    add_evaluate_parser(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    if args.command == "evaluate":
        from flaskproof.commands.evaluate import execute

        return execute(args)
    return int(ExitCode.USAGE)
