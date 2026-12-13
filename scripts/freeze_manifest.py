from __future__ import annotations

import hashlib
import sys
from pathlib import Path

MANIFEST = Path(__file__).resolve().parent.parent / "lab" / "manifest" / "ground_truth_v1.json"
DIGEST = MANIFEST.with_suffix(".sha256")


def manifest_digest() -> str:
    return hashlib.sha256(MANIFEST.read_bytes()).hexdigest()


def main() -> int:
    if "--check" in sys.argv:
        if not DIGEST.exists():
            print("manifest is not frozen yet")
            return 1
        ok = DIGEST.read_text(encoding="utf-8").strip() == manifest_digest()
        print("manifest frozen and unchanged" if ok else "MANIFEST CHANGED AFTER FREEZE")
        return 0 if ok else 1
    DIGEST.write_text(manifest_digest() + "\n", encoding="utf-8")
    print(f"froze {MANIFEST.name}: {manifest_digest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
