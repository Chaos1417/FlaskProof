from __future__ import annotations

import pytest

from flaskproof.contracts.scope import Origin
from flaskproof.core.errors import ScopeConfigError
from flaskproof.core.urlcanon import (
    build_url,
    decode_path_once,
    encode_pairs,
    parse_target,
    resolve_dot_segments,
    resolve_location,
    split_url,
)


def test_parse_target_accepts_loopback_ipv4_and_ipv6() -> None:
    v4 = parse_target("http://127.0.0.1:5000")
    assert v4 == Origin(scheme="http", host="127.0.0.1", port=5000)
    v4_default = parse_target("http://127.0.0.1/")
    assert v4_default == Origin(scheme="http", host="127.0.0.1", port=80)
    v6 = parse_target("https://[::1]:8443")
    assert v6 == Origin(scheme="https", host="::1", port=8443)
    v6_default = parse_target("https://[::1]")
    assert v6_default == Origin(scheme="https", host="::1", port=443)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://localhost:5000",
        "http://127.0.0.2:5000",
        "http://127.1:5000",
        "http://2130706433:5000",
        "http://[::ffff:127.0.0.1]:5000",
        "http://[0:0:0:0:0:0:0:1]:5000",
        "http://user@127.0.0.1:5000",
        "http://127.0.0.1:5000/app",
        "http://127.0.0.1:5000/?a=1",
        "http://127.0.0.1:5000/#frag",
        "ftp://127.0.0.1:5000",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:",
        "http://127.0.0.1:5000\\bad",
        "http://127.0.0.1:5000\n",
    ],
)
def test_parse_target_rejects_invalid_urls(bad_url: str) -> None:
    with pytest.raises(ScopeConfigError):
        parse_target(bad_url)


def test_split_and_build_url_roundtrip() -> None:
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    url = build_url(origin, "/search", (("q", "a b"), ("page", "1")))
    assert url == "http://127.0.0.1:5000/search?q=a%20b&page=1"
    parts = split_url(url)
    assert parts.origin == origin
    assert parts.path == "/search"
    assert parts.query == (("q", "a b"), ("page", "1"))


def test_encode_pairs_encodes_reserved_chars() -> None:
    assert encode_pairs((("a/b", "1+2=3&4"),)) == "a%2Fb=1%2B2%3D3%264"


def test_resolve_location_and_path_helpers() -> None:
    assert resolve_location("http://127.0.0.1:5000/a/b", "../c") == "http://127.0.0.1:5000/c"
    assert decode_path_once("/a%2Fb/%2e%2e/c") == "/a/b/../c"
    assert resolve_dot_segments("/a/b/../c") == "/a/c"
    assert resolve_dot_segments("/a/../../b/") == "/b/"
    assert resolve_dot_segments("/") == "/"
