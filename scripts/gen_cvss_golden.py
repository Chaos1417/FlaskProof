from __future__ import annotations

import itertools
import json
from pathlib import Path

from cvss import CVSS3

METRICS = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "HLN",
    "I": "HLN",
    "A": "HLN",
}


def all_vectors() -> list[str]:
    keys = list(METRICS)
    vectors = []
    for combo in itertools.product(*(METRICS[k] for k in keys)):
        body = "/".join(f"{k}:{v}" for k, v in zip(keys, combo, strict=True))
        vectors.append(f"CVSS:3.1/{body}")
    return vectors


def main() -> None:
    golden = {}
    for vector in all_vectors():
        base = CVSS3(vector).scores()[0]
        golden[vector] = float(f"{float(base):.1f}")
    out = Path(__file__).resolve().parent.parent / "tests" / "data" / "cvss31_golden.json"
    out.write_text(json.dumps(golden, sort_keys=True, indent=0) + "\n", encoding="utf-8")
    print(f"wrote {len(golden)} vectors to {out}")


if __name__ == "__main__":
    main()
