from __future__ import annotations

import json
from pathlib import Path

import pytest

from flaskproof.contracts.profile import AccountRef, TargetProfile
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.errors import ScopeConfigError


def test_auth_file_loads_credentials_and_hides_password_in_repr(tmp_path: Path) -> None:
    auth_path = tmp_path / "auth.json"
    auth_path.write_text(
        json.dumps(
            {
                "users": {
                    "user_key": {"username": "alice", "password": "test-password-not-real"}
                }
            }
        ),
        encoding="utf-8",
    )
    profile = TargetProfile(
        name="lab",
        accounts=(AccountRef(role="user", username="alice", secret_key="user_key"),),
    )
    creds = AuthFileCredentialSource().load(profile, str(auth_path))
    assert len(creds) == 1
    assert creds[0].role == "user"
    assert creds[0].username == "alice"
    assert creds[0].password == "test-password-not-real"
    assert "test-password-not-real" not in repr(creds[0])


def test_auth_file_missing_or_incomplete_raises_without_leaking(tmp_path: Path) -> None:
    profile = TargetProfile(
        name="lab",
        accounts=(AccountRef(role="user", username="alice", secret_key="user_key"),),
    )
    source = AuthFileCredentialSource()
    with pytest.raises(ScopeConfigError):
        source.load(profile, str(tmp_path / "missing.json"))
    bad_path = tmp_path / "auth.json"
    bad_path.write_text(json.dumps({"users": {}}), encoding="utf-8")
    with pytest.raises(ScopeConfigError):
        source.load(profile, str(bad_path))
