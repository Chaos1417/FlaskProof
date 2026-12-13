from __future__ import annotations

import json
import os
from pathlib import Path

from flaskproof.contracts.enums import HttpMethod, ParamLocation
from flaskproof.contracts.profile import (
    AccountRef,
    BenignInput,
    CommandEndpoint,
    CsrfTarget,
    LoginFlow,
    MutationRule,
    ObjectOwnership,
    ProtectedRoute,
    ResetEndpoint,
    StoredXssTarget,
    TargetProfile,
)
from lab.config import LabSettings
from lab.db import LabState


def build_profile(settings: LabSettings, state: LabState) -> TargetProfile:
    accounts = (
        AccountRef(role="user_a", username="user_a", secret_key="user_a"),
        AccountRef(role="user_b", username="user_b", secret_key="user_b"),
        AccountRef(role="admin", username="admin", secret_key="admin"),
    )
    logins = tuple(
        LoginFlow(
            role=account.role,
            login_path="/login",
            username_field="username",
            password_field="password",
            session_cookie="lab_sid",
            post_login_marker="Logged in as",
            verify_path="/profile",
        )
        for account in accounts
    )
    mutations = (
        MutationRule(method=HttpMethod.POST, path="/users/lookup", idempotent=True),
        MutationRule(method=HttpMethod.POST, path="/guestbook", idempotent=False),
        MutationRule(method=HttpMethod.POST, path="/settings/email", idempotent=False),
        MutationRule(method=HttpMethod.POST, path="/profile/bio", idempotent=False),
    )
    csrf_targets = (
        CsrfTarget(
            role="user_a",
            form_path="/settings",
            action_path="/settings/email",
            field_name="email",
            verify_path="/settings",
            verify_marker_prefix="mail-",
        ),
        CsrfTarget(
            role="user_a",
            form_path="/profile",
            action_path="/profile/bio",
            field_name="bio",
            verify_path="/profile",
            verify_marker_prefix="bio-",
        ),
    )
    stored_xss = (
        StoredXssTarget(
            post_path="/guestbook",
            field_name="message",
            display_path="/guestbook",
            poster_role="user_a",
            viewer_role="user_b",
        ),
    )
    ownerships = (
        ObjectOwnership(
            path_template="/orders/{id}",
            param="id",
            location=ParamLocation.PATH_SEGMENT,
            object_id="2",
            owner_role="user_b",
            attacker_role="user_a",
            marker="ORDER-B-2-MARKER",
        ),
        ObjectOwnership(
            path_template="/documents/view",
            param="doc_id",
            location=ParamLocation.QUERY,
            object_id="7",
            owner_role="user_b",
            attacker_role="user_a",
            marker="DOC-B-7-MARKER",
        ),
    )
    protected = (
        ProtectedRoute(
            path="/admin/users",
            allowed_roles=("admin",),
            probe_role="user_a",
            marker="ADMIN-USERS-MARKER",
        ),
    )
    benign = (
        BenignInput(param="category", values=("books", "tools")),
        BenignInput(param="author", values=("alice", "bob")),
        BenignInput(param="q", values=("lamp", "desk")),
    )
    return TargetProfile(
        name="FlaskProof lab",
        accounts=accounts,
        logins=logins,
        mutations=mutations,
        reset=ResetEndpoint(method=HttpMethod.POST, path="/__lab__/reset"),
        csrf_targets=csrf_targets,
        stored_xss_targets=stored_xss,
        ownerships=ownerships,
        protected_routes=protected,
        traversal_canary_token=settings.canary_token,
        traversal_canary_relpath="outside/canary.txt",
        command_endpoints=(
            CommandEndpoint(
                path="/diag/echo",
                param="msg",
                method=HttpMethod.GET,
            ),
        ),
        benign_inputs=benign,
        session_cookie_names=("lab_sid",),
    )


def write_auth_file(path: Path, settings: LabSettings) -> None:
    data = {
        "users": {
            "user_a": {"username": "user_a", "password": settings.user_a_password},
            "user_b": {"username": "user_b", "password": settings.user_b_password},
            "admin": {"username": "admin", "password": settings.admin_password},
        }
    }
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
    if os.name != "nt":
        path.chmod(0o600)
