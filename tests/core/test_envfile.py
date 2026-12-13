from __future__ import annotations

import os
from pathlib import Path

from flaskproof.core.envfile import ensure_secret, load_env, parse_env, write_env


def test_parse_env_strips_comments_and_quotes() -> None:
    raw = """
    # comment
    KEY_ONE=alpha
    KEY_TWO="beta=gamma"
    KEY_THREE='delta'

    """
    assert parse_env(raw) == {"KEY_ONE": "alpha", "KEY_TWO": "beta=gamma", "KEY_THREE": "delta"}


def test_write_load_and_ensure_secret(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"
    write_env(env_path, {"B": "2", "A": "1"})
    assert load_env(env_path) == {"A": "1", "B": "2"}
    if os.name != "nt":
        assert (env_path.stat().st_mode & 0o777) == 0o600
    secret_a = ensure_secret(env_path, "API_KEY")
    assert len(secret_a) >= 32
    assert ensure_secret(env_path, "API_KEY") == secret_a
