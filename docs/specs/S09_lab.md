# S09 - lab/

Top-level package `lab/` (not inside `src/`). Imports: stdlib, `flask`/`werkzeug`, `flaskproof.contracts`, `flaskproof.defense.middleware`. Read EVALUATION.md sections 1-2 first; this file is the exact behavior. **The vulnerable twin must contain no real flaw that is not one of the 28 manifest rows.** Intentional flaws live only in the places named below, each guarded by a `Controls` flag so the hardened twin is the same app with every flag on.

## Files
| File | Content |
|---|---|
| `lab/__init__.py`, `lab/config.py` | `load_settings()`: `FLASK_SECRET_KEY` via `ensure_secret`-equivalent code written locally (lab must not import `flaskproof.core`), per-run passwords via `secrets.token_urlsafe(16)` unless `LAB_USER_A_PASSWORD`/`LAB_USER_B_PASSWORD` are set; `.env` parsed locally |
| `lab/controls.py` | frozen `Controls` (flags in EVALUATION section 2) with `vulnerable()` / `hardened()` |
| `lab/db.py` | `LabState`: in-memory `sqlite3` (`check_same_thread=False` + lock), `seed()`, `reset()`; users store salted `pbkdf2_hmac` hashes |
| `lab/sessions.py` | server-side store `sid -> {user, csrf, created}`; `SessionStore.start()`, `adopt(sid)`, `rotate(sid)`, `destroy(sid)`; sid = `secrets.token_urlsafe(24)` |
| `lab/sinks.py` | `simulated_shell(command: str) -> str`: split on `;`, `&&`, `\|\|`, `\|`, newline; each part: `echo <rest>` prints the rest (strip one level of matching quotes), anything else prints `sh: command not found`. No process is ever spawned |
| `lab/app_factory.py` | `create_app(controls, state, store, settings) -> Flask`; registers blueprints, `before_request` (ensure `lab_sid`), `after_request` (headers, cookie flags), error handler (only when `controls.error_handler`) |
| `lab/routes_sqli.py` | `/item`, `/products`, `/search`, `/users/lookup`, `/articles`, `/profile/view` |
| `lab/routes_xss.py` | `/greet`, `/feedback`, `/promo`, `/guestbook` |
| `lab/routes_files.py` | `/files`, `/download`, `/goto`, `/leave`, `/diag/echo` |
| `lab/routes_access.py` | `/login`, `/logout`, `/profile`, `/settings`, `/settings/email`, `/profile/bio`, `/profile/secure-form`, `/orders/<int:order_id>`, `/documents/view`, `/admin/users`, `/admin/public-status` |
| `lab/routes_config.py` | `/api/profile`, `/api/public`, `/report`, `/`, `/home`, `/about`, `/status`, `/help/errors`, `/ticker`, `/slow`, `/echo-safe`, `/blocked`, `/__lab__/reset` |
| `lab/profile_builder.py` | `build_profile(settings, state) -> TargetProfile` and `write_auth_file(path, settings)` |
| `lab/launcher.py` | `LabLauncher` implements `TargetLauncher` |
| `lab/run.py` | `python -m lab.run --profile vulnerable\|hardened [--port N]` prints URL and the paths of `profile.json` and `auth.json` |
| `lab/templates/*.html`, `lab/static/style.css` | `base.html` nav links every GET route below; no inline script/style; all forms have `name`s |
| `lab/data/docs/readme.txt`, `guide.txt` | served by `/files` and `/download` |
| `lab/data/outside/canary.txt` | created by `load_settings()` if missing, content `FPCANARY_<16 hex>` (token also kept in settings for the profile); never inside `docs/` |

## Seed data (deterministic)
Users: `user_a` (id 1), `user_b` (id 2), `admin` (id 3; role admin). Items 1-5. Products: category `books` (3 rows), `tools` (2). Articles: author `alice` (2), `bob` (2). Orders: id 1 owner user_a marker `ORDER-A-1-MARKER`; id 2 owner user_b marker `ORDER-B-2-MARKER`. Documents: id 3 owner user_a `DOC-A-3-MARKER`; id 7 owner user_b `DOC-B-7-MARKER`. Guestbook starts with 2 benign messages. Emails and bios have seed values.

## Route behavior (V = vulnerable twin, H = hardened twin)
SQL pages catch `sqlite3.Error` themselves; no SQL page may produce a traceback.
- `GET /item?id=` V: `SELECT id,name,description FROM items WHERE id = <id>` (string concatenation); on error print `Database error: <message>` in `<pre>` (HTTP 200). H: `request.args.get("id", type=int)`; invalid => 400 page "Invalid id"; parameterized.
- `GET /products?category=` V: `WHERE category = '<v>'`; errors swallowed => "No products found". H: parameterized.
- `GET /search?q=` V: `WHERE name LIKE '%<q>%'`; error text printed. H: parameterized with `%` wrapping in Python.
- `GET|POST /users/lookup` form field `username`; V: `WHERE username = '<u>'`, errors swallowed, prints "N user(s) found" and the usernames. H: parameterized. POST is idempotent.
- `GET /articles?author=` V: `WHERE author = "<a>"` (double quotes), errors swallowed. H: parameterized.
- `GET /profile/view?uid=` V: `WHERE (id = <uid>)`, error text printed, shows public username. H: int cast + parameterized.
- `GET /greet?name=` V: `<p>Hello, {{ name|safe }}!</p>`. H: autoescaped. `GET /feedback?topic=` V: `<input name="topic" value="{{ topic|safe }}">`. H: autoescaped. `GET /promo?code=` V: `<div class=banner data-code={{ code|safe }}>Promo</div>`. H: `data-code="{{ code }}"`.
- `GET|POST /guestbook`: requires login (both twins). POST inserts then `302 -> /guestbook` (post/redirect/get). V renders messages with `|safe`; H escapes.
- `GET /files?name=` V: `open(os.path.join(DOCS, name))`, missing => 404 "not found" (caught). H: `safe_join` + `resolve()` prefix check. `GET /download?file=` V: `cleaned = file.replace("../", ""); path = join(DOCS, unquote(cleaned))` (bypass by `....//` and double encoding). H: unquote once, resolve, require prefix.
- `GET /goto?url=` V: `redirect(url)` (302). H: only values starting with a single `/` are used, else `/home`. `GET /leave?target=` same behavior; relative values work in both twins (decoy for scanner: only the sentinel counts).
- `GET /diag/echo?msg=` V: `<pre>{{ simulated_shell("echo " + msg) }}</pre>`. H: `msg` must fullmatch `[\w .,:-]{0,80}` else 400; output is the escaped message.
- `GET|POST /login` V: `store.adopt(current sid)` and set `user` on that same sid. H: `store.rotate(sid)` (new sid, old destroyed). On success `302 -> /profile`. Wrong password => 200 with "Invalid credentials", never reveals which field.
- `GET /logout` destroys the session (a decoy for the destructive-path rule; the scanner must never request it).
- `GET /profile` login required (302 `/login` otherwise); shows `Logged in as <username>` and the bio form (`/profile/bio`) and current bio. `GET /settings` shows `Current email: <email>` and the email form. `POST /settings/email` and `POST /profile/bio`: V no token check; H require form field `csrf_token` equal to the session token else 403 (H forms contain the hidden field; V forms do not). Values are stored and shown escaped in both twins.
- `GET /profile/secure-form` + `POST /profile/secure-form`: token enforced in **both** twins (decoy).
- `GET /orders/<id>`, `GET /documents/view?doc_id=`: login required in both twins (302 to `/login` when anonymous). V: returns the row if it exists. H: returns it only if the owner is the session user, else 404.
- `GET /admin/users`: login required. V: any logged-in user sees `ADMIN-USERS-MARKER` and the user list. H: role must be `admin` else 403. `GET /admin/public-status`: public, shows "admin area status: ok".
- `GET /api/profile`: login required JSON. V: if `Origin` header present, `Access-Control-Allow-Origin: <that origin>` and `Access-Control-Allow-Credentials: true`. H: no CORS headers. `GET /api/public`: `Access-Control-Allow-Origin: *`, no credentials header (both twins).
- `GET /report?n=` computes `100 // int(n)`; V: unhandled exception (debugger traceback page). H: `@app.errorhandler(Exception)` returns generic 500 "Something went wrong." and logs server-side. This is the only route allowed to raise.
- Headers (every response, via `after_request`): both twins `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; H adds `Content-Security-Policy: default-src 'self'` and `X-Content-Type-Options: nosniff`.
- Cookie `lab_sid` (the only cookie): V no flags besides `Path=/`; H `HttpOnly; SameSite=Lax; Path=/`. A new session is created by `before_request` on the first request that has no valid `lab_sid`.
- Debugger: `launcher` wraps the V app in `werkzeug.debug.DebuggedApplication(app, evalex=True, console_path="/console")`; H is never wrapped (so `/console` is 404). No tool ever submits a PIN.
- Decoys exactly as EVALUATION section 2: `/help/errors`, `/ticker` (random + timestamp), `/slow` (random 100-900 ms `time.sleep`), `/echo-safe?msg=`, `/blocked?q=` (403 with fixed body when value contains `'` or `<`), `/about`, `/status`, `/home`.
- `POST /__lab__/reset`: `state.reset()`, `store.clear()`, returns `ok`. Present in both twins, only reachable on loopback.
- `GET /` renders `base.html` with links to every GET page above (with default query values so the crawler discovers params) and form pages; `/logout` and `/__lab__/reset` are not linked.

## Launcher
`LabLauncher.start(profile_name, rules)`: `Controls.vulnerable()` for `"vulnerable"`, `hardened()` for `"hardened"`; builds state/store/settings; creates the app; wraps debugger (V only), then `VirtualPatchMiddleware` (outermost) if `rules` given; `werkzeug.serving.make_server("127.0.0.1", 0, app, threaded=True)` in a daemon thread; writes `profile.json` (via `contracts.serde.dumps_pretty`) and `auth.json` (0600 best effort) into a fresh `tempfile.mkdtemp()`; returns a `LabTarget` (implements `RunningTarget`) whose `reset()` calls `state.reset(); store.clear()` and `stop()` calls `server.shutdown()`, `server_close()`, joins the thread and removes the temp dir.

## Profile (profile_builder.py) - exact
accounts: `user_a`, `user_b`, `admin` (secret_key = role). logins for all three: `/login`, fields `username`/`password`, cookie `lab_sid`, marker `Logged in as`, verify_path `/profile`. mutations: POST `/users/lookup` (idempotent), POST `/guestbook`, POST `/settings/email`, POST `/profile/bio`. reset: POST `/__lab__/reset`. csrf_targets: (`user_a`, `/settings`, `/settings/email`, `email`, `/settings`, `mail-`), (`user_a`, `/profile`, `/profile/bio`, `bio`, `/profile`, `bio-`). stored_xss_targets: post `/guestbook` field `message`, display `/guestbook`, poster `user_a`, viewer `user_b`. ownerships: (`/orders/{id}`, `id`, PATH_SEGMENT, `2`, owner `user_b`, attacker `user_a`, `ORDER-B-2-MARKER`), (`/documents/view`, `doc_id`, QUERY, `7`, `user_b`, `user_a`, `DOC-B-7-MARKER`). protected_routes: (`/admin/users`, allowed `("admin",)`, probe `user_a`, `ADMIN-USERS-MARKER`). traversal token + relpath `outside/canary.txt`. command_endpoints: `/diag/echo` param `msg`. benign_inputs: `category -> (books, tools)`, `author -> (alice, bob)`, `q -> (lamp, desk)`. session_cookie_names `("lab_sid",)`.
`auth.json`: `{"users": {"user_a": {"username": "user_a", "password": "<random>"}, "user_b": {...}, "admin": {...}}}`.

## Tests (`tests/lab/`)
- `test_lab_proofs_injection.py`: one parametrized proof per manifest row GT-01..GT-15 using the Flask test client and no scanner code (e.g. GT-01 `GET /item?id=1'` body matches a DB signature; GT-11 `GET /files?name=../outside/canary.txt` contains the token written by the fixture), and the same table asserting the **hardened** twin defeats each proof. `test_lab_routes_identical.py`: sorted `(rule, methods)` lists equal between twins. These use `create_app` directly; there is no launcher yet.
- `test_lab_proofs_access.py`: proofs for GT-16..GT-28 (GT-27 sid unchanged across login; GT-25 reflected Origin; GT-26 `/console` marker through the launcher because the debugger wrapper lives there), hardened twin defeats each.
- `test_lab_no_extra_flaws.py`: decoys behave as documented in both twins (escaped reflection, static error-text page, public pages, secure form, wildcard CORS, blocked page); no SQL page returns a traceback; `/report` raises only in V.
- `tests/defense/test_middleware.py` (spec S07) and `test_launcher.py`: starts both twins on port 0, serves `/`, resets state, stops cleanly, writes profile/auth with random passwords that never appear in repr/log output, `auth.json` is 0600 on POSIX, profile round-trips through `loads_into(TargetProfile, ...)`, the V twin serves `/console` and the H twin returns 404 for it, and a ruleset wraps the app with the middleware.
