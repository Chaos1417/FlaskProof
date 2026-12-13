from __future__ import annotations

import argparse
import threading

from flaskproof.contracts.protocols import RunningTarget
from lab.launcher import LabLauncher


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run an authorized FlaskProof lab twin")
    parser.add_argument("--profile", choices=("vulnerable", "hardened"), required=True)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    if args.port < 0 or args.port > 65535:
        parser.error("--port must be between 0 and 65535")
    return args


def print_target(target: RunningTarget) -> None:
    url = target.origin.base_url
    print(f"FlaskProof lab: {url}")
    print(f"Profile: {target.profile_path}")
    print(f"Auth file: {target.auth_file}")


def main() -> int:
    args = parse_args()
    launcher = LabLauncher()
    target = launcher.start(profile_name=args.profile, rules=None, port=args.port)
    print_target(target)

    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        target.stop()
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
