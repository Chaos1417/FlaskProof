from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

STEPS: tuple[tuple[str, ...], ...] = (
    ("ruff", "check", "."),
    ("mypy", "src", "lab"),
    ("pytest",),
)


def run(args: tuple[str, ...]) -> bool:
    print("$ python -m " + " ".join(args), flush=True)
    return subprocess.run([sys.executable, "-m", *args], cwd=ROOT, check=False).returncode == 0


def main() -> int:
    failed = [step[0] for step in STEPS if not run(step)]
    if failed:
        print(f"CHECK FAILED at: {', '.join(failed)}")
        return 1
    print("CHECK PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())