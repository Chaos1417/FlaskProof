from __future__ import annotations

from dataclasses import dataclass, field

from flaskproof.contracts.enums import HttpMethod, ParamLocation
from flaskproof.contracts.serde import secret_field


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountRef:
    role: str
    username: str
    secret_key: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Credentials:
    role: str
    username: str
    password: str = secret_field("")


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginFlow:
    role: str
    login_path: str
    username_field: str
    password_field: str
    session_cookie: str
    post_login_marker: str = ""
    verify_path: str = ""
    extra_fields: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class MutationRule:
    method: HttpMethod
    path: str
    idempotent: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ResetEndpoint:
    method: HttpMethod
    path: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CsrfTarget:
    role: str
    form_path: str
    action_path: str
    field_name: str
    verify_path: str
    verify_marker_prefix: str


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredXssTarget:
    post_path: str
    field_name: str
    display_path: str
    poster_role: str
    viewer_role: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ObjectOwnership:
    path_template: str
    param: str
    location: ParamLocation
    object_id: str
    owner_role: str
    attacker_role: str
    marker: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ProtectedRoute:
    path: str
    allowed_roles: tuple[str, ...]
    probe_role: str
    marker: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandEndpoint:
    path: str
    param: str
    method: HttpMethod = HttpMethod.GET


@dataclass(frozen=True, slots=True, kw_only=True)
class BenignInput:
    param: str
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class TargetProfile:
    name: str
    accounts: tuple[AccountRef, ...] = ()
    logins: tuple[LoginFlow, ...] = ()
    mutations: tuple[MutationRule, ...] = ()
    reset: ResetEndpoint | None = None
    csrf_targets: tuple[CsrfTarget, ...] = ()
    stored_xss_targets: tuple[StoredXssTarget, ...] = ()
    ownerships: tuple[ObjectOwnership, ...] = ()
    protected_routes: tuple[ProtectedRoute, ...] = ()
    traversal_canary_token: str | None = None
    traversal_canary_relpath: str = ""
    command_endpoints: tuple[CommandEndpoint, ...] = ()
    benign_inputs: tuple[BenignInput, ...] = ()
    session_cookie_names: tuple[str, ...] = field(default_factory=tuple)
