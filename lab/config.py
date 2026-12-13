from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from flaskproof.contracts.serde import secret_field

LAB_ROOT = Path(__file__).resolve().parent
LAB_DATA = LAB_ROOT / "data"
DOCS_DIR = LAB_DATA / "docs"
OUTSIDE_DIR = LAB_DATA / "outside"
ENV_PATH = LAB_ROOT.parent / ".env"


@dataclass(frozen=True, slots=True, kw_only=True)
class LabSettings:
    secret_key: str = secret_field("")
    user_a_password: str = secret_field("")
    user_b_password: str = secret_field("")
    admin_password: str = secret_field("")
    canary_token: str = ""
    docs_dir: Path = DOCS_DIR
    outside_dir: Path = OUTSIDE_DIR


def parse_env(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        clean_key = key.strip()
        if not clean_key:
            continue
        clean_value = value.strip()
        if (
            len(clean_value) >= 2
            and clean_value[0] == clean_value[-1]
            and clean_value[0] in ("'", '"')
        ):
            clean_value = clean_value[1:-1]
        values[clean_key] = clean_value
    return values


def load_env(path: Path = ENV_PATH) -> dict[str, str]:
    if not path.is_file():
        return {}
    return parse_env(path.read_text(encoding="utf-8"))


def write_env(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{key}={values[key]}" for key in sorted(values)]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")
    if os.name != "nt":
        path.chmod(0o600)


def ensure_secret(path: Path = ENV_PATH) -> str:
    values = load_env(path)
    existing = os.environ.get("FLASK_SECRET_KEY", values.get("FLASK_SECRET_KEY", ""))
    if existing:
        return existing
    generated = secrets.token_urlsafe(32)
    values["FLASK_SECRET_KEY"] = generated
    write_env(path, values)
    return generated


def choose_password(environment_name: str) -> str:
    configured = os.environ.get(environment_name, "")
    if configured:
        return configured
    return secrets.token_urlsafe(16)


def ensure_canary() -> str:
    OUTSIDE_DIR.mkdir(parents=True, exist_ok=True)
    canary_path = OUTSIDE_DIR / "canary.txt"
    if canary_path.is_file():
        existing = canary_path.read_text(encoding="utf-8").strip()
        if existing.startswith("FPCANARY_"):
            return existing
    token = f"FPCANARY_{secrets.token_hex(16)}"
    canary_path.write_text(token + "\n", encoding="utf-8", newline="\n")
    return token


def load_settings() -> LabSettings:
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    OUTSIDE_DIR.mkdir(parents=True, exist_ok=True)
    return LabSettings(
        secret_key=ensure_secret(),
        user_a_password=choose_password("LAB_USER_A_PASSWORD"),
        user_b_password=choose_password("LAB_USER_B_PASSWORD"),
        admin_password=choose_password("LAB_ADMIN_PASSWORD"),
        canary_token=ensure_canary(),
        docs_dir=DOCS_DIR,
        outside_dir=OUTSIDE_DIR,
    )
