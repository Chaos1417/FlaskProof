from __future__ import annotations

from flaskproof.contracts.report import RemediationSnippet

SNIPPETS: tuple[RemediationSnippet, ...] = (
    RemediationSnippet(
        remediation_id="flask_csrf_protect",
        title="Enforce per-session CSRF tokens on state-changing requests",
        explanation=(
            "State-changing POST routes without CSRF validation accept forged cross-origin "
            "submissions. Generate a session-bound token with secrets.token_urlsafe and verify "
            "it with hmac.compare_digest, or enable Flask-WTF CSRFProtect."
        ),
        vulnerable_snippet=(
            '@app.post("/profile/update")\n'
            'def update_profile():\n'
            '    save_bio(current_user.id, request.form["bio"])\n'
            '    return redirect("/profile")'
        ),
        fixed_snippet=(
            'import hmac, secrets\n\n'
            'def issue_csrf() -> str:\n'
            '    return session.setdefault("csrf", secrets.token_urlsafe(32))\n\n'
            '@app.post("/profile/update")\n'
            'def update_profile():\n'
            '    sent = request.form.get("csrf_token", "")\n'
            '    if not hmac.compare_digest(sent, session.get("csrf", "")):\n'
            '        abort(403)\n'
            '    save_bio(current_user.id, request.form["bio"])\n'
            '    return redirect("/profile")'
        ),
        references=("OWASP Cross-Site Request Forgery Prevention Cheat Sheet", "CWE-352: Cross-Site Request Forgery (CSRF)"),
    ),
    RemediationSnippet(
        remediation_id="flask_idor_ownership_check",
        title="Scope object queries to the authenticated owner",
        explanation=(
            "Fetching records solely by primary key lets authenticated users read other users' "
            "data. Filter the query by both the record id and the current user's owner_id, and "
            "return 404 when no matching row exists."
        ),
        vulnerable_snippet=(
            '@app.get("/orders/<int:order_id>")\n'
            'def get_order(order_id: int):\n'
            '    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()\n'
            '    return jsonify(dict(row))'
        ),
        fixed_snippet=(
            '@app.get("/orders/<int:order_id>")\n'
            'def get_order(order_id: int):\n'
            '    row = db.execute(\n'
            '        "SELECT * FROM orders WHERE id = ? AND owner_id = ?",\n'
            '        (order_id, current_user.id),\n'
            '    ).fetchone()\n'
            '    if row is None:\n'
            '        abort(404)\n'
            '    return jsonify(dict(row))'
        ),
        references=("OWASP Insecure Direct Object Reference Prevention Cheat Sheet", "CWE-639: Authorization Bypass Through User-Controlled Key"),
    ),
    RemediationSnippet(
        remediation_id="flask_forced_browse_role_check",
        title="Enforce role-based authorization on privileged routes",
        explanation=(
            "Hiding admin links in the UI does not protect the underlying endpoint from direct "
            "requests. Apply a server-side role decorator that checks the authenticated user's "
            "role and returns 403 Forbidden for unauthorized callers."
        ),
        vulnerable_snippet=(
            '@app.get("/admin/audit")\n'
            'def admin_audit():\n'
            '    return render_template("audit.html")'
        ),
        fixed_snippet=(
            'def require_role(role: str):\n'
            '    def decorator(fn):\n'
            '        @wraps(fn)\n'
            '        def wrapper(*args, **kwargs):\n'
            '            if getattr(current_user, "role", None) != role:\n'
            '                abort(403)\n'
            '            return fn(*args, **kwargs)\n'
            '        return wrapper\n'
            '    return decorator\n'
            '@app.get("/admin/audit")\n'
            '@require_role("admin")\n'
            'def admin_audit(): return render_template("audit.html")'
        ),
        references=("OWASP Authorization Cheat Sheet", "CWE-862: Missing Authorization"),
    ),
    RemediationSnippet(
        remediation_id="flask_session_rotate",
        title="Regenerate the session identifier upon authentication",
        explanation=(
            "Reusing a pre-login session cookie after authentication allows session fixation "
            "attacks. Issue a fresh session identifier at login, copy only needed state, and "
            "invalidate the old session record."
        ),
        vulnerable_snippet=(
            '@app.post("/login")\n'
            'def login():\n'
            '    user = authenticate(request.form["user"], request.form["pass"])\n'
            '    session["user_id"] = user.id\n'
            '    return redirect("/")'
        ),
        fixed_snippet=(
            '@app.post("/login")\n'
            'def login():\n'
            '    user = authenticate(request.form["user"], request.form["pass"])\n'
            '    old_sid = request.cookies.get("lab_sid")\n'
            '    session_store.drop(old_sid)\n'
            '    new_sid = session_store.create(user_id=user.id)\n'
            '    resp = redirect("/")\n'
            '    resp.set_cookie("lab_sid", new_sid, httponly=True, samesite="Lax")\n'
            '    return resp'
        ),
        references=("OWASP Session Management Cheat Sheet", "CWE-384: Session Fixation"),
    ),
    RemediationSnippet(
        remediation_id="flask_security_headers",
        title="Set defensive HTTP security headers on every response",
        explanation=(
            "Missing security headers leave browsers without defense-in-depth against framing, "
            "MIME sniffing, and script injection. Attach Content-Security-Policy, "
            "X-Content-Type-Options, X-Frame-Options, and Referrer-Policy in after_request."
        ),
        vulnerable_snippet=(
            '@app.after_request\n'
            'def add_headers(resp):\n'
            '    return resp'
        ),
        fixed_snippet=(
            '@app.after_request\n'
            'def add_headers(resp):\n'
            '    resp.headers["Content-Security-Policy"] = "default-src \'self\'; frame-ancestors \'none\'"\n'
            '    resp.headers["X-Content-Type-Options"] = "nosniff"\n'
            '    resp.headers["X-Frame-Options"] = "DENY"\n'
            '    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"\n'
            '    return resp'
        ),
        references=(
            "OWASP HTTP Headers Cheat Sheet",
            "CWE-693: Protection Mechanism Failure",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_cookie_flags",
        title="Harden session and application cookies with HttpOnly, SameSite, and Secure",
        explanation=(
            "Cookies without HttpOnly, SameSite, or Secure flags are exposed to script access, "
            "cross-site requests, or cleartext transport. Configure Flask's session cookie "
            "settings and pass explicit flags to response.set_cookie."
        ),
        vulnerable_snippet=(
            'app.config["SESSION_COOKIE_HTTPONLY"] = False\n'
            'resp.set_cookie("lab_sid", sid)'
        ),
        fixed_snippet=(
            'app.config.update(\n'
            '    SESSION_COOKIE_HTTPONLY=True,\n'
            '    SESSION_COOKIE_SAMESITE="Lax",\n'
            '    SESSION_COOKIE_SECURE=True,\n'
            ')\n'
            'resp.set_cookie(\n'
            '    "lab_sid", sid, httponly=True, samesite="Lax", secure=True\n'
            ')'
        ),
        references=(
            "OWASP Session Management Cheat Sheet",
            "CWE-1004: Sensitive Cookie Without HttpOnly Flag",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_cors_allowlist",
        title="Restrict CORS to an explicit origin allowlist",
        explanation=(
            "Reflecting arbitrary Origin headers alongside Access-Control-Allow-Credentials: true "
            "lets untrusted sites read authenticated responses. Compare the request Origin against "
            "a fixed allowlist and never combine wildcard or reflected origins with credentials."
        ),
        vulnerable_snippet=(
            'origin = request.headers.get("Origin", "")\n'
            'resp.headers["Access-Control-Allow-Origin"] = origin\n'
            'resp.headers["Access-Control-Allow-Credentials"] = "true"'
        ),
        fixed_snippet=(
            'ALLOWED_ORIGINS = frozenset({"https://app.example.invalid"})\n'
            'origin = request.headers.get("Origin", "")\n'
            'if origin in ALLOWED_ORIGINS:\n'
            '    resp.headers["Access-Control-Allow-Origin"] = origin\n'
            '    resp.headers["Vary"] = "Origin"'
        ),
        references=(
            "OWASP Cross-Origin Resource Sharing Cheat Sheet",
            "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_debug_disable",
        title="Disable Flask debug mode and Werkzeug console",
        explanation=(
            "Running Flask with debug=True exposes the interactive Werkzeug debugger and "
            "detailed stack traces. Always set debug=False in production and drive configuration "
            "from environment variables."
        ),
        vulnerable_snippet=(
            'if __name__ == "__main__":\n'
            '    app.run(debug=True)'
        ),
        fixed_snippet=(
            'import os\n\n'
            'if __name__ == "__main__":\n'
            '    is_dev = os.environ.get("FLASK_DEBUG", "0") == "1"\n'
            '    app.run(debug=False if not is_dev else False)'
        ),
        references=(
            "OWASP Error Handling Cheat Sheet",
            "CWE-489: Active Debug Code",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_error_handler",
        title="Return generic error responses and log details server-side",
        explanation=(
            "Unhandled exceptions that return tracebacks or file paths leak internal structure to "
            "callers. Register an @app.errorhandler(Exception) handler that logs the exception "
            "server-side and returns a generic 500 response."
        ),
        vulnerable_snippet=(
            '@app.errorhandler(Exception)\n'
            'def handle_error(exc: Exception):\n'
            '    return f"Internal error: {exc!r}", 500'
        ),
        fixed_snippet=(
            '@app.errorhandler(Exception)\n'
            'def handle_error(exc: Exception):\n'
            '    app.logger.exception("Unhandled request error")\n'
            '    return "Internal Server Error", 500'
        ),
        references=(
            "OWASP Error Handling Cheat Sheet",
            "CWE-209: Generation of Error Message Containing Sensitive Information",
        ),
    ),
)
