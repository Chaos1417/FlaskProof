from __future__ import annotations

from flaskproof.core.cookies import CookieJar


def test_cookie_jar_update_get_pairs_and_forget() -> None:
    jar = CookieJar()
    jar.update("user", ("lab_sid=abc123; Path=/; HttpOnly", "prefs=dark; Path=/"))
    assert jar.get("user", "lab_sid") == "abc123"
    assert jar.names("user") == ("lab_sid", "prefs")
    assert jar.pairs("user") == (("lab_sid", "abc123"), ("prefs", "dark"))
    jar.update("user", ("lab_sid=xyz789; Path=/",))
    assert jar.get("user", "lab_sid") == "xyz789"
    jar.forget("user")
    assert jar.pairs("user") == ()
    assert jar.get("user", "lab_sid") is None
