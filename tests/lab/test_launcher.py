from __future__ import annotations

import http.client
import json
import os
from pathlib import Path

from lab.launcher import LabLauncher

from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.serde import loads_into


def fetch(origin: object, path: str) -> tuple[int, dict[str, str], bytes]:
    base = origin.base_url  # type: ignore[attr-defined]
    host = origin.host  # type: ignore[attr-defined]
    port = int(origin.port)  # type: ignore[attr-defined]
    connection = http.client.HTTPConnection(host, port, timeout=5)
    connection.request("GET", path)
    response = connection.getresponse()
    body = response.read()
    headers = {name.lower(): value for name, value in response.getheaders()}
    connection.close()
    del base
    return response.status, headers, body


def test_launcher_vulnerable_and_hardened() -> None:
    launcher = LabLauncher()
    vulnerable = launcher.start(profile_name="vulnerable", rules=None)
    try:
        status, _, body = fetch(vulnerable.origin, "/")
        assert status == 200
        assert b"FlaskProof" in body
        console_status, _, console_body = fetch(vulnerable.origin, "/console")
        assert console_status == 200
        assert b"Werkzeug" in console_body or b"console" in console_body.lower()
        profile_text = Path(vulnerable.profile_path).read_text(encoding="utf-8")
        profile = loads_into(TargetProfile, profile_text)
        assert profile.name == "FlaskProof lab"
        auth_data = json.loads(Path(vulnerable.auth_file).read_text(encoding="utf-8"))
        assert set(auth_data["users"]) == {"user_a", "user_b", "admin"}
        if os.name != "nt":
            assert Path(vulnerable.auth_file).stat().st_mode & 0o777 == 0o600
        vulnerable.reset()
        vulnerable.reset()
        repr_text = repr(vulnerable)
        assert all(password not in repr_text for password in (
            auth_data["users"]["user_a"]["password"],
            auth_data["users"]["user_b"]["password"],
            auth_data["users"]["admin"]["password"],
        ))
    finally:
        vulnerable.stop()

    hardened = launcher.start(profile_name="hardened", rules=None)
    try:
        status, _, _ = fetch(hardened.origin, "/console")
        assert status == 404
        status, _, _ = fetch(hardened.origin, "/")
        assert status == 200
    finally:
        hardened.stop()


def test_launcher_middleware_rules() -> None:
    from flaskproof.contracts.defense import VirtualPatchRule, VirtualPatchRuleSet
    from flaskproof.contracts.enums import FindingClass, HttpMethod, RuleKind

    rule = VirtualPatchRule(
        rule_id="test-rule",
        finding_fingerprint="test-fingerprint",
        finding_class=FindingClass.SQLI_ERROR,
        kind=RuleKind.BLOCK_PATTERN,
        method=HttpMethod.GET,
        path="/item",
        param="id",
        patterns=(r"'",),
    )
    target = LabLauncher().start(profile_name="vulnerable", rules=VirtualPatchRuleSet(rules=(rule,)))
    try:
        status, _, body = fetch(target.origin, "/item?id=1%27")
        assert status == 403
        assert body == b"Blocked by FlaskProof virtual patch."
    finally:
        target.stop()
