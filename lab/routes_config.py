from __future__ import annotations

import random
import time

from flask import Blueprint, Response, jsonify, render_template, request

from lab.controls import Controls
from lab.db import LabState
from lab.sessions import SessionStore

routes_config = Blueprint("routes_config", __name__)


def _state() -> LabState:
    return routes_config.state  # type: ignore[attr-defined]


def _store() -> SessionStore:
    return routes_config.store  # type: ignore[attr-defined]


def _controls() -> Controls:
    return routes_config.controls  # type: ignore[attr-defined]


def _sid() -> str:
    return request.cookies.get("lab_sid", "")


@routes_config.get("/api/profile")
def api_profile() -> tuple[Response, int]:
    username = _store().get_user(_sid())
    if username is None:
        return jsonify({"error": "login required"}), 401
    row = _state().get_user(username)
    response = jsonify({
        "username": username,
        "email": str(row["email"]) if row is not None else "",
        "role": str(row["role"]) if row is not None else "",
    })
    origin = request.headers.get("Origin")
    if origin and not _controls().cors_allowlist:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response, 200


@routes_config.get("/api/public")
def api_public() -> Response:
    response = jsonify({"status": "public"})
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response


@routes_config.get("/report")
def report() -> str:
    value = int(request.args.get("n", "0"))
    result = 100 // value
    return str(result)


@routes_config.get("/about")
def about() -> str:
    return render_template("static_page.html", title="About", text="Authorized local FlaskProof lab.")


@routes_config.get("/status")
def status() -> str:
    return render_template("static_page.html", title="Status", text="Lab status: ok")


@routes_config.get("/help/errors")
def help_errors() -> str:
    return render_template(
        "static_page.html",
        title="Help",
        text="sqlite3.OperationalError Traceback (most recent call last)",
    )


@routes_config.get("/ticker")
def ticker() -> str:
    value = random.SystemRandom().randrange(1_000_000)
    return render_template("static_page.html", title="Ticker", text=f"{value}")


@routes_config.get("/slow")
def slow() -> str:
    delay = random.SystemRandom().randint(100, 900) / 1000
    time.sleep(delay)
    return render_template("static_page.html", title="Slow", text="Slow decoy completed")


@routes_config.get("/echo-safe")
def echo_safe() -> str:
    message = request.args.get("msg", "")
    return render_template("echo_safe.html", message=message)


@routes_config.get("/blocked")
def blocked() -> tuple[str, int]:
    query = request.args.get("q", "")
    if "'" in query or "<" in query:
        return "Request blocked", 403
    return "Request allowed", 200


@routes_config.get("/home")
def home() -> str:
    return render_template("base.html")


@routes_config.get("/admin/public-status")
def admin_public_status() -> str:
    return "admin area status: ok"


@routes_config.post("/__lab__/reset")
def reset() -> tuple[Response, int]:
    _state().reset()
    return jsonify({"status": "ok"}), 200
