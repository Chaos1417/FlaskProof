from __future__ import annotations

from pathlib import Path
from urllib.parse import unquote

from flask import Blueprint, abort, redirect, render_template, request, send_file
from werkzeug.utils import safe_join
from werkzeug.wrappers import Response

from lab.config import LabSettings
from lab.controls import Controls
from lab.sinks import is_safe_echo_message, simulated_shell

routes_files = Blueprint("routes_files", __name__)


def _controls() -> Controls:
    return routes_files.controls  # type: ignore[attr-defined]


def _settings() -> LabSettings:
    return routes_files.settings  # type: ignore[attr-defined]


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
        return True
    except ValueError:
        return False


@routes_files.get("/files")
def files() -> str:
    name = request.args.get("name", "")
    settings = _settings()
    if _controls().traversal_safe:
        joined = safe_join(str(settings.docs_dir), name)
        if joined is None:
            abort(404, description="not found")
        path = Path(joined).resolve()
        if not _is_within(path, settings.docs_dir):
            abort(404, description="not found")
    else:
        path = settings.docs_dir / name
    try:
        content = path.read_text(encoding="utf-8")
        return render_template("files_list.html", content=content, error=None)
    except (FileNotFoundError, OSError):
        abort(404, description="not found")


@routes_files.get("/download")
def download() -> Response:
    file_name = request.args.get("file", "")
    settings = _settings()
    if _controls().traversal_safe:
        cleaned = unquote(file_name)
        candidate = (settings.docs_dir / cleaned).resolve()
        if not _is_within(candidate, settings.docs_dir):
            abort(404, description="not found")
    else:
        cleaned = unquote(file_name).replace("../", "")
        candidate = (settings.docs_dir / cleaned).resolve()
    if not candidate.is_file():
        abort(404, description="not found")
    return send_file(candidate, mimetype="text/plain", as_attachment=True)


def _safe_redirect(target: str) -> str:
    if target.startswith("/") and not target.startswith("//"):
        return target
    return "/home"


@routes_files.get("/goto")
def goto() -> Response:
    url = request.args.get("url", "")
    if _controls().redirect_allowlist:
        return redirect(_safe_redirect(url))
    return redirect(url)


@routes_files.get("/leave")
def leave() -> Response:
    target = request.args.get("target", "")
    if _controls().redirect_allowlist:
        return redirect(_safe_redirect(target))
    return redirect(target)


@routes_files.get("/diag/echo")
def diag_echo() -> str | tuple[str, int]:
    message = request.args.get("msg", "")
    if _controls().command_safe:
        if not is_safe_echo_message(message):
            return render_template("diag_echo.html", output="", error="Invalid message"), 400
        return render_template("diag_echo.html", output=message, error=None)
    output = simulated_shell("echo " + message)
    return render_template("diag_echo.html", output=output, error=None)
