from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from pathlib import Path


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        clean_key = key.strip()
        if not clean_key:
            continue
        clean_val = val.strip()
        if len(clean_val) >= 2 and clean_val[0] == clean_val[-1] and clean_val[0] in ("'", '"'):
            clean_val = clean_val[1:-1]
        out[clean_key] = clean_val
    return out


def load_env(path: str | Path) -> dict[str, str]:
    target = Path(path)
    if not target.is_file():
        return {}
    return parse_env(target.read_text(encoding="utf-8"))


def write_env(path: str | Path, values: Mapping[str, str]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{key}={values[key]}" for key in sorted(values)]
    content = "\n".join(lines) + ("\n" if lines else "")
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    if os.name != "nt":
        target.chmod(0o600)


def ensure_secret(path: str | Path, key: str, nbytes: int = 32) -> str:
    values = load_env(path)
    existing = values.get(key, "")
    if existing:
        return existing
    generated = secrets.token_urlsafe(nbytes)
    values[key] = generated
    write_env(path, values)
    return generated
