from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit

from flaskproof.contracts.scope import ALLOWED_LOOPBACK_HOSTS, ALLOWED_SCHEMES, Origin
from flaskproof.core.errors import ScopeConfigError

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


@dataclass(frozen=True, slots=True, kw_only=True)
class UrlParts:
    origin: Origin
    path: str
    query: tuple[tuple[str, str], ...]


def has_forbidden_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch == "\\":
            return True
    return False


def extract_port(netloc: str, scheme: str) -> int:
    host_part = netloc.rsplit("]", 1)[1] if netloc.startswith("[") and "]" in netloc else netloc
    if ":" not in host_part:
        return DEFAULT_PORTS[scheme]
    _, _, raw_port = host_part.partition(":")
    if not raw_port or not raw_port.isdigit():
        raise ScopeConfigError("invalid port in target URL")
    port = int(raw_port)
    if port < 1 or port > 65535:
        raise ScopeConfigError("port out of range")
    return port


def parse_target(url: str) -> Origin:
    if not url or has_forbidden_chars(url):
        raise ScopeConfigError("target URL contains forbidden characters")
    if "?" in url or "#" in url:
        raise ScopeConfigError("target URL must not contain query or fragment")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ScopeConfigError("malformed target URL") from exc
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ScopeConfigError("target scheme must be http or https")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ScopeConfigError("target URL must not contain userinfo")
    if parsed.path not in ("", "/"):
        raise ScopeConfigError("target URL must not contain a non-root path")
    host = parsed.hostname
    if not host:
        raise ScopeConfigError("target URL missing host")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ScopeConfigError("target host must be a literal loopback IP") from exc
    if str(addr) != host or host not in ALLOWED_LOOPBACK_HOSTS:
        raise ScopeConfigError("target host must be literal 127.0.0.1 or ::1")
    port = extract_port(parsed.netloc, parsed.scheme)
    return Origin(scheme=parsed.scheme, host=host, port=port)


def split_url(url: str) -> UrlParts:
    parsed = urlsplit(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ScopeConfigError("unsupported scheme")
    host = parsed.hostname or ""
    port = extract_port(parsed.netloc, parsed.scheme)
    origin = Origin(scheme=parsed.scheme, host=host, port=port)
    path = parsed.path or "/"
    query = tuple(parse_qsl(parsed.query, keep_blank_values=True))
    return UrlParts(origin=origin, path=path, query=query)


def encode_pairs(pairs: Sequence[tuple[str, str]]) -> str:
    return "&".join(f"{quote(key, safe='')}={quote(val, safe='')}" for key, val in pairs)


def build_url(origin: Origin, path: str, query: Sequence[tuple[str, str]] = ()) -> str:
    clean_path = path if path.startswith("/") else f"/{path}"
    base = f"{origin.base_url}{clean_path}"
    if not query:
        return base
    return f"{base}?{encode_pairs(query)}"


def resolve_location(base_url: str, location: str) -> str:
    return urljoin(base_url, location)


def decode_path_once(path: str) -> str:
    return unquote(path)


def resolve_dot_segments(path: str) -> str:
    if not path:
        return "/"
    trailing = path.endswith("/") or path.endswith("/.") or path.endswith("/..") or path in (".", "..")
    stack: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if stack:
                stack.pop()
            continue
        stack.append(segment)
    if not stack:
        return "/"
    joined = "/" + "/".join(stack)
    return f"{joined}/" if trailing else joined
