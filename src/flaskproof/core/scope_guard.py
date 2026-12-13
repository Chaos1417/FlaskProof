from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from flaskproof.contracts.enums import HttpMethod, ScopeCode
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.scope import (
    ALLOWED_LOOPBACK_HOSTS,
    ALLOWED_SCHEMES,
    DESTRUCTIVE_PATH_PATTERN,
    Origin,
)
from flaskproof.core.urlcanon import (
    DEFAULT_PORTS,
    decode_path_once,
    has_forbidden_chars,
    resolve_dot_segments,
)

MAX_URL_LENGTH = 2048
_DESTRUCTIVE_RE = re.compile(DESTRUCTIVE_PATH_PATTERN)


@dataclass(frozen=True, slots=True, kw_only=True)
class ScopeDecision:
    code: ScopeCode
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.code is ScopeCode.ALLOWED


class ScopeGuard:
    def __init__(
        self,
        origin: Origin,
        path_prefix: str = "/",
        profile: TargetProfile | None = None,
    ) -> None:
        self._origin = origin
        self._path_prefix = resolve_dot_segments(path_prefix or "/")
        self._allowed_posts = self._collect_allowed_posts(profile)

    @staticmethod
    def _collect_allowed_posts(profile: TargetProfile | None) -> frozenset[str]:
        if profile is None:
            return frozenset()
        paths: set[str] = set()
        for rule in profile.mutations:
            if rule.method is HttpMethod.POST:
                paths.add(resolve_dot_segments(rule.path))
        for login in profile.logins:
            paths.add(resolve_dot_segments(login.login_path))
        if profile.reset is not None and profile.reset.method is HttpMethod.POST:
            paths.add(resolve_dot_segments(profile.reset.path))
        return frozenset(paths)

    def _matches_prefix(self, norm_path: str) -> bool:
        if self._path_prefix == "/":
            return norm_path.startswith("/")
        prefix = self._path_prefix.rstrip("/")
        return norm_path == prefix or norm_path.startswith(f"{prefix}/")

    def _check_inner(self, url: str, method: HttpMethod) -> ScopeDecision:
        if not url or len(url) > MAX_URL_LENGTH:
            return ScopeDecision(code=ScopeCode.MALFORMED_URL, detail="empty or oversized URL")
        if has_forbidden_chars(url):
            return ScopeDecision(code=ScopeCode.CONTROL_CHARS, detail="forbidden characters in URL")
        try:
            parsed = urlsplit(url)
        except ValueError:
            return ScopeDecision(code=ScopeCode.MALFORMED_URL, detail="urlsplit failed")
        if parsed.scheme not in ALLOWED_SCHEMES:
            return ScopeDecision(code=ScopeCode.SCHEME_NOT_ALLOWED, detail="scheme not allowed")
        if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
            return ScopeDecision(code=ScopeCode.USERINFO_PRESENT, detail="userinfo not allowed")
        if parsed.fragment or "#" in url:
            return ScopeDecision(code=ScopeCode.FRAGMENT_PRESENT, detail="fragment not allowed")
        host = parsed.hostname
        if not host:
            return ScopeDecision(code=ScopeCode.HOST_NOT_LITERAL_LOOPBACK, detail="missing host")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return ScopeDecision(code=ScopeCode.HOST_NOT_LITERAL_LOOPBACK, detail="non-literal host")
        if str(addr) != host or host not in ALLOWED_LOOPBACK_HOSTS:
            return ScopeDecision(code=ScopeCode.HOST_NOT_LITERAL_LOOPBACK, detail="host not loopback")
        port = self._extract_port(parsed.netloc, parsed.scheme)
        if port is None:
            return ScopeDecision(code=ScopeCode.MALFORMED_URL, detail="invalid port")
        if port != self._origin.port:
            return ScopeDecision(code=ScopeCode.PORT_NOT_ALLOWED, detail="port mismatch")
        if parsed.scheme != self._origin.scheme or host != self._origin.host:
            return ScopeDecision(code=ScopeCode.OFF_ORIGIN, detail="off origin")
        norm_path = resolve_dot_segments(decode_path_once(parsed.path or "/"))
        if not self._matches_prefix(norm_path):
            return ScopeDecision(code=ScopeCode.PATH_OUTSIDE_PREFIX, detail="outside path prefix")
        is_allowlisted_post = method is HttpMethod.POST and norm_path in self._allowed_posts
        if method is HttpMethod.GET:
            pass
        elif method is HttpMethod.POST:
            if not is_allowlisted_post:
                return ScopeDecision(code=ScopeCode.MUTATION_NOT_ALLOWLISTED, detail="post not allowlisted")
        else:
            return ScopeDecision(code=ScopeCode.METHOD_NOT_ALLOWED, detail="method not allowed")
        if _DESTRUCTIVE_RE.search(norm_path) and not is_allowlisted_post:
            return ScopeDecision(code=ScopeCode.DESTRUCTIVE_PATH, detail="destructive path blocked")
        return ScopeDecision(code=ScopeCode.ALLOWED)

    @staticmethod
    def _extract_port(netloc: str, scheme: str) -> int | None:
        host_part = netloc.rsplit("]", 1)[1] if netloc.startswith("[") and "]" in netloc else netloc
        if ":" not in host_part:
            return DEFAULT_PORTS[scheme]
        _, _, raw_port = host_part.partition(":")
        if not raw_port or not raw_port.isdigit():
            return None
        port = int(raw_port)
        if port < 1 or port > 65535:
            return None
        return port

    def check(self, url: str, method: HttpMethod) -> ScopeDecision:
        try:
            return self._check_inner(url, method)
        except Exception:
            return ScopeDecision(code=ScopeCode.GUARD_ERROR, detail="guard error")
