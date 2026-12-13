from __future__ import annotations

from flask import Flask, Response, g, render_template, request

from lab.config import LabSettings
from lab.controls import Controls
from lab.db import LabState
from lab.routes_access import routes_access
from lab.routes_config import routes_config
from lab.routes_files import routes_files
from lab.routes_sqli import routes_sqli
from lab.routes_xss import routes_xss
from lab.sessions import SessionStore


def create_app(
    controls: Controls,
    state: LabState | None = None,
    store: SessionStore | None = None,
    settings: LabSettings | None = None,
) -> Flask:
    app = Flask(__name__)
    lab_state = state or LabState(settings)
    lab_store = store or SessionStore()
    lab_settings = settings or lab_state.settings
    app.config.update(SECRET_KEY=lab_settings.secret_key, TESTING=False)
    app.extensions["lab_state"] = lab_state
    app.extensions["lab_store"] = lab_store
    app.extensions["lab_settings"] = lab_settings
    app.extensions["lab_controls"] = controls

    routes_sqli.state = lab_state  # type: ignore[attr-defined]
    routes_sqli.controls = controls  # type: ignore[attr-defined]
    routes_xss.state = lab_state  # type: ignore[attr-defined]
    routes_xss.store = lab_store  # type: ignore[attr-defined]
    routes_xss.controls = controls  # type: ignore[attr-defined]
    routes_files.settings = lab_settings  # type: ignore[attr-defined]
    routes_files.controls = controls  # type: ignore[attr-defined]
    routes_access.state = lab_state  # type: ignore[attr-defined]
    routes_access.store = lab_store  # type: ignore[attr-defined]
    routes_access.controls = controls  # type: ignore[attr-defined]
    routes_config.state = lab_state  # type: ignore[attr-defined]
    routes_config.store = lab_store  # type: ignore[attr-defined]
    routes_config.controls = controls  # type: ignore[attr-defined]

    app.register_blueprint(routes_sqli)
    app.register_blueprint(routes_xss)
    app.register_blueprint(routes_files)
    app.register_blueprint(routes_access)
    app.register_blueprint(routes_config)

    @app.before_request
    def ensure_lab_session() -> None:
        sid = request.cookies.get("lab_sid", "")
        if not lab_store.is_valid(sid):
            sid = lab_store.start()
            g.lab_sid_new = sid
        g.lab_sid = sid

    @app.after_request
    def add_security_controls(response: Response) -> Response:
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if controls.security_headers:
            response.headers["Content-Security-Policy"] = "default-src 'self'"
            response.headers["X-Content-Type-Options"] = "nosniff"
        sid = getattr(g, "lab_sid", "")
        if not sid:
            sid = lab_store.start()
        response.set_cookie(
            "lab_sid",
            sid,
            httponly=controls.cookie_httponly,
            samesite="Lax" if controls.cookie_samesite else None,
            path="/",
        )
        return response

    if controls.error_handler:
        @app.errorhandler(Exception)
        def generic_error(_exc: Exception) -> tuple[str, int]:
            return "Something went wrong.", 500

    @app.get("/")
    def index() -> str:
        return render_template("base.html")

    @app.errorhandler(404)
    def not_found(_exc: Exception) -> tuple[str, int]:
        return "not found", 404

    @app.errorhandler(403)
    def forbidden(_exc: Exception) -> tuple[str, int]:
        return "Request blocked", 403

    return app
