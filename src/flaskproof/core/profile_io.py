from __future__ import annotations

from pathlib import Path

from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.serde import dumps_pretty, loads_into


def load_profile(path: str | Path) -> TargetProfile:
    text = Path(path).read_text(encoding="utf-8")
    return loads_into(TargetProfile, text)


def save_profile(profile: TargetProfile, path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(dumps_pretty(profile))
