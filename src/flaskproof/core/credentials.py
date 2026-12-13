from __future__ import annotations

import json
from pathlib import Path

from flaskproof.contracts.profile import Credentials, TargetProfile
from flaskproof.core.errors import ScopeConfigError


class AuthFileCredentialSource:
    def load(self, profile: TargetProfile, auth_file: str) -> tuple[Credentials, ...]:
        path = Path(auth_file)
        if not path.is_file():
            raise ScopeConfigError("auth file does not exist")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ScopeConfigError("auth file is not valid JSON") from exc
        if not isinstance(data, dict):
            raise ScopeConfigError("auth file root must be a JSON object")
        users = data.get("users")
        if not isinstance(users, dict):
            raise ScopeConfigError("auth file missing users mapping")
        loaded: list[Credentials] = []
        for account in profile.accounts:
            entry = users.get(account.secret_key)
            if not isinstance(entry, dict):
                raise ScopeConfigError(f"missing credentials for role {account.role}")
            username = entry.get("username")
            password = entry.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                raise ScopeConfigError(f"invalid credentials shape for role {account.role}")
            loaded.append(Credentials(role=account.role, username=username, password=password))
        return tuple(loaded)
