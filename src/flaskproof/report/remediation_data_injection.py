from __future__ import annotations

from flaskproof.contracts.report import RemediationSnippet

SNIPPETS: tuple[RemediationSnippet, ...] = (
    RemediationSnippet(
        remediation_id="flask_sqli_parameterize",
        title="Use parameterized SQL queries",
        explanation=(
            "Interpolating request parameters into SQL strings allows attackers to alter query logic. "
            "Bind all user-supplied values as query parameters and validate expected integer types "
            "before executing the statement."
        ),
        vulnerable_snippet=(
            'item_id = request.args.get("id", "")\n'
            'row = cursor.execute(\n'
            '    f"SELECT id, name FROM items WHERE id = {item_id}"\n'
            ').fetchone()'
        ),
        fixed_snippet=(
            'item_id = request.args.get("id", type=int)\n'
            'if item_id is None:\n'
            '    abort(400)\n'
            'row = cursor.execute(\n'
            '    "SELECT id, name FROM items WHERE id = ?",\n'
            '    (item_id,),\n'
            ').fetchone()'
        ),
        references=(
            "OWASP SQL Injection Prevention Cheat Sheet",
            "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_xss_autoescape",
        title="Keep Jinja autoescaping enabled and avoid |safe",
        explanation=(
            "Marking untrusted input with |safe or disabling autoescape lets raw HTML reach the "
            "browser. Keep Jinja2 autoescaping enabled, always quote HTML attributes, and use "
            "markupsafe.escape when building HTML fragments in Python."
        ),
        vulnerable_snippet=(
            '<!-- template.html -->\n'
            '<p class="bio">{{ user_bio | safe }}</p>\n'
            '<a href={{ next_url }}>Continue</a>'
        ),
        fixed_snippet=(
            '<!-- template.html -->\n'
            '<p class="bio">{{ user_bio }}</p>\n'
            '<a href="{{ next_url }}">Continue</a>\n'
            '# In Python: safe_text = markupsafe.escape(raw_text)'
        ),
        references=(
            "OWASP Cross Site Scripting Prevention Cheat Sheet",
            "CWE-79: Improper Neutralization of Input During Web Page Generation",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_redirect_allowlist",
        title="Validate redirect targets against an allowlist",
        explanation=(
            "Redirecting directly to a user-supplied URL enables phishing via open redirects. "
            "Parse the target with urllib.parse.urlsplit and allow only relative paths or "
            "explicitly allowlisted same-host destinations."
        ),
        vulnerable_snippet=(
            'next_url = request.args.get("next", "/")\n'
            'return redirect(next_url)'
        ),
        fixed_snippet=(
            'from urllib.parse import urlsplit\n\n'
            'next_url = request.args.get("next", "/")\n'
            'parts = urlsplit(next_url)\n'
            'if parts.scheme or parts.netloc:\n'
            '    return redirect("/")\n'
            'return redirect(next_url)'
        ),
        references=(
            "OWASP Unvalidated Redirects and Forwards Cheat Sheet",
            "CWE-601: URL Redirection to Untrusted Site",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_traversal_safe_join",
        title="Constrain file paths with safe_join and base-directory checks",
        explanation=(
            "Concatenating a filename from the request onto a base path allows ../ sequences to "
            "escape the intended directory. Use werkzeug.utils.safe_join, resolve the path, and "
            "verify it remains inside the resolved base directory."
        ),
        vulnerable_snippet=(
            'filename = request.args.get("file", "")\n'
            'target = os.path.join(BASE_DIR, filename)\n'
            'return send_file(target)'
        ),
        fixed_snippet=(
            'from pathlib import Path\n'
            'from werkzeug.utils import safe_join\n\n'
            'filename = request.args.get("file", "")\n'
            'joined = safe_join(str(BASE_DIR), filename)\n'
            'if joined is None:\n'
            '    abort(400)\n'
            'resolved = Path(joined).resolve()\n'
            'if not resolved.is_relative_to(BASE_DIR.resolve()):\n'
            '    abort(403)\n'
            'return send_file(resolved)'
        ),
        references=(
            "OWASP Path Traversal Cheat Sheet",
            "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
        ),
    ),
    RemediationSnippet(
        remediation_id="flask_command_no_shell",
        title="Avoid shell invocation and validate arguments strictly",
        explanation=(
            "Passing user input to a shell interpreter allows command injection via separators "
            "such as ; or &&. Prefer native Python APIs; if an external binary is required, "
            "pass an argument list to subprocess.run with shell=False and strict allowlisting."
        ),
        vulnerable_snippet=(
            'host = request.args.get("host", "")\n'
            'out = subprocess.check_output(f"ping -c 1 {host}", shell=True)'
        ),
        fixed_snippet=(
            'import re, subprocess\n'
            'host = request.args.get("host", "")\n'
            'if not re.fullmatch(r"[A-Za-z0-9.-]{1,64}", host):\n'
            '    abort(400)\n'
            'proc = subprocess.run(\n'
            '    ["/bin/echo", host],\n'
            '    shell=False,\n'
            '    capture_output=True,\n'
            '    text=True,\n'
            '    check=True,\n'
            ')'
        ),
        references=(
            "OWASP OS Command Injection Defense Cheat Sheet",
            "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        ),
    ),
)
