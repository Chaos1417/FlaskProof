from __future__ import annotations

from flask import Blueprint, redirect, render_template, request
from werkzeug.wrappers import Response

from lab.controls import Controls
from lab.db import LabState
from lab.sessions import SessionStore

routes_xss = Blueprint("routes_xss", __name__)


def _store() -> SessionStore:
    return routes_xss.store  # type: ignore[attr-defined]


def _controls() -> Controls:
    return routes_xss.controls  # type: ignore[attr-defined]


def _state() -> LabState:
    return routes_xss.state  # type: ignore[attr-defined]


@routes_xss.get("/greet")
def greet() -> str:
    name = request.args.get("name", "")
    return render_template("xss_greet.html", name=name, vulnerable=not _controls().xss_escape)


@routes_xss.get("/feedback")
def feedback() -> str:
    topic = request.args.get("topic", "")
    return render_template("xss_feedback.html", topic=topic, vulnerable=not _controls().xss_escape)


@routes_xss.get("/promo")
def promo() -> str:
    code = request.args.get("code", "")
    return render_template("xss_promo.html", code=code, vulnerable=not _controls().xss_escape)


def _current_username() -> str | None:
    sid = request.cookies.get("lab_sid", "")
    return _store().get_user(sid)


@routes_xss.route("/guestbook", methods=["GET", "POST"])
def guestbook() -> str | Response:
    username = _current_username()
    if username is None:
        return redirect("/login", code=302)
    if request.method == "POST":
        message = request.form.get("message", "")
        _state().add_guestbook_message(username, message)
        return redirect("/guestbook", code=302)
    messages = _state().guestbook_messages()
    return render_template(
        "xss_guestbook.html",
        messages=messages,
        vulnerable=not _controls().xss_escape,
    )
