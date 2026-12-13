from __future__ import annotations

import secrets

from flask import Blueprint, g, redirect, render_template, request
from werkzeug.wrappers import Response

from lab.controls import Controls
from lab.db import LabState
from lab.sessions import SessionStore

routes_access = Blueprint("routes_access", __name__)


def _state() -> LabState:
    return routes_access.state  # type: ignore[attr-defined]


def _store() -> SessionStore:
    return routes_access.store  # type: ignore[attr-defined]


def _controls() -> Controls:
    return routes_access.controls  # type: ignore[attr-defined]


def _sid() -> str:
    return request.cookies.get("lab_sid", "")


def _username() -> str | None:
    return _store().get_user(_sid())


def _require_login() -> Response | None:
    if _username() is None:
        return redirect("/login", code=302)
    return None


@routes_access.route("/login", methods=["GET", "POST"])
def login() -> str | Response:
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        row = _state().authenticate(username, password)
        if row is None:
            return render_template("login.html", error="Invalid credentials")
        sid = _sid()
        sid = _store().rotate(sid) if _controls().session_rotate else _store().adopt(sid)
        _store().set_user(sid, str(row["username"]))
        g.lab_sid = sid
        response = redirect("/profile", code=302)
        response.set_cookie(
            "lab_sid",
            sid,
            httponly=_controls().cookie_httponly,
            samesite="Lax" if _controls().cookie_samesite else None,
            path="/",
        )
        return response
    return render_template("login.html", error=None)


@routes_access.get("/logout")
def logout() -> Response:
    _store().destroy(_sid())
    response = redirect("/login", code=302)
    response.delete_cookie("lab_sid", path="/")
    return response


@routes_access.get("/profile")
def profile() -> str | Response:
    denied = _require_login()
    if denied is not None:
        return denied
    username = _username()
    row = _state().get_user(username or "")
    bio = str(row["bio"]) if row is not None else ""
    csrf_token = _store().get_csrf(_sid()) if _controls().csrf_tokens else ""
    return render_template("profile.html", username=username, bio=bio, csrf_token=csrf_token)


@routes_access.get("/settings")
def settings() -> str | Response:
    denied = _require_login()
    if denied is not None:
        return denied
    username = _username()
    row = _state().get_user(username or "")
    email = str(row["email"]) if row is not None else ""
    csrf_token = _store().get_csrf(_sid()) if _controls().csrf_tokens else ""
    return render_template("settings.html", email=email, csrf_token=csrf_token)


def _valid_csrf() -> bool:
    submitted = request.form.get("csrf_token", "")
    actual = _store().get_csrf(_sid())
    return bool(submitted) and secrets.compare_digest(submitted, actual)


@routes_access.post("/settings/email")
def settings_email() -> Response | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Not logged in", 302
    if _controls().csrf_tokens and not _valid_csrf():
        return "Forbidden", 403
    username = _username()
    if username is not None:
        _state().update_email(username, request.form.get("email", ""))
    return redirect("/settings")


@routes_access.post("/profile/bio")
def profile_bio() -> Response | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Not logged in", 302
    if _controls().csrf_tokens and not _valid_csrf():
        return "Forbidden", 403
    username = _username()
    if username is not None:
        _state().update_bio(username, request.form.get("bio", ""))
    return redirect("/profile")


@routes_access.route("/profile/secure-form", methods=["GET", "POST"])
def secure_form() -> str | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Redirect to login", 302
    if request.method == "POST" and not _valid_csrf():
        return "Forbidden", 403
    return render_template("secure_form.html", csrf_token=_store().get_csrf(_sid()))


@routes_access.get("/orders/<int:order_id>")
def order(order_id: int) -> str | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Redirect to login", 302
    row = _state().get_order(order_id)
    if row is None:
        return "not found", 404
    if _controls().owner_checks and str(row["owner"]) != _username():
        return "not found", 404
    return render_template("object_view.html", marker=str(row["marker"]), kind="order")


@routes_access.get("/documents/view")
def document_view() -> str | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Redirect to login", 302
    try:
        document_id = int(request.args.get("doc_id", ""))
    except ValueError:
        return "not found", 404
    row = _state().get_document(document_id)
    if row is None:
        return "not found", 404
    if _controls().owner_checks and str(row["owner"]) != _username():
        return "not found", 404
    return render_template("object_view.html", marker=str(row["marker"]), kind="document")


@routes_access.get("/admin/users")
def admin_users() -> str | tuple[str, int]:
    denied = _require_login()
    if denied is not None:
        return "Redirect to login", 302
    username = _username()
    row = _state().get_user(username or "")
    if _controls().admin_role_check and (row is None or str(row["role"]) != "admin"):
        return "Forbidden", 403
    users = _state().execute("SELECT id,username,role FROM users ORDER BY id")
    return render_template("admin_users.html", users=users)
