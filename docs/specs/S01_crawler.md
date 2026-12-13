# S01 - crawler/

Package `src/flaskproof/crawler/`. Imports: `contracts`, `core`. Third-party allowed: `bs4`, `html5lib`.

## Files and API
| File | API |
|---|---|
| `html_extract.py` | `extract_page(html: str, page_url: str) -> ExtractedPage(links: tuple[str, ...], forms: tuple[Form, ...])` |
| `surface.py` | `SurfaceBuilder`: `add(endpoint)` merges by `Endpoint.key` (union of parameters, keep lowest depth); `skip(url, reason)`; `build(origin, stats) -> SurfaceMap` sorted by key |
| `crawler.py` | `Crawler(transport, guard, config, clock)`; `crawl(role: str, seeds: Sequence[str] = ("/",)) -> SurfaceMap` |
| `auth.py` | `SessionManager(transport, profile, credentials, redactor)` implements `SessionOps` |

## html_extract rules
- Parse with `BeautifulSoup(html, "html5lib")` inside `try/except Exception` (including `RecursionError`); on failure return empty lists.
- Inputs capped: first 1 MiB of text, 200 links, 20 forms, 50 fields per form.
- Links: `a[href]`, `area[href]`, `form[action]`; resolve with `urljoin(page_url, href)`; drop fragment; drop schemes other than http/https (`mailto:`, `javascript:`, `tel:`, `data:`); drop empty. Return in document order, de-duplicated.
- Forms: `method` defaults to GET; only GET/POST kept (others ignored). `enctype` default `application/x-www-form-urlencoded`. Fields from `input`, `textarea`, `select` (default value = first option or selected option) that have a `name`. `Parameter.location` is `QUERY` for GET forms and `FORM` for POST forms. Skip `input type` in `submit, button, image, reset`; mark `hidden=True` for `type=hidden`; a `type=file` field makes the whole form `UPLOAD` (not crawled and recorded in `skipped` as `UPLOAD_FORM`). `has_csrf_field` = any hidden field whose lowercase name contains `csrf`, `xsrf` or equals `token`/`authenticity_token`/`_token`. `mutating = method is POST`. `action_path` = path of the resolved action (empty action = current page path).

## Crawler algorithm (deterministic BFS)
1. Queue of `(url, depth)` seeded with the origin base URL + seed paths, in sorted order. `visited` set of canonical URLs (`build_url` with query pairs sorted).
2. Pop; skip if depth > `max_depth`, if `urls >= max_urls`, if `PhaseBudgetExhausted`. Run `guard.check`; denied => `skip(SCOPE_DENIED)` (the transport also logs it). Destructive path => `skip(DESTRUCTIVE_PATH)`.
3. Only GET. `follow_redirects(transport, request(purpose=CRAWL, phase=CRAWL), max_hops)`. Use the final result for extraction; every hop's URL is recorded as visited.
4. If `Content-Type` is not `text/html`: record the endpoint (status, content type) and do not parse.
5. Create `Endpoint(role, GET, path, url, parameters from query string, forms from page, source, depth, content_type)`. One crawl visit per `Endpoint.key`; later URLs with the same key are `DUPLICATE`.
6. For each form: add an `Endpoint` for `form.action_path` with the form's method and parameters, `source="form"`. POST forms are recorded, never submitted.
7. Enqueue unseen in-scope links at `depth + 1` (sorted).
8. `CrawlStats.stopped_by`: `exhausted`, `depth`, `url_limit`, `budget`, `wall_clock`.
Request count must not exceed `budget_plan.crawl`.

## SessionManager (auth.py)
- `roles()` -> `("anonymous",)` + roles that logged in successfully.
- `login(role)`: find `LoginFlow` for role and `Credentials`; `forget(role)`; GET `login_path` (purpose CRAWL, phase ACCESS_CONFIG); read hidden fields of the first form with a password input; POST username, password, hidden fields, `extra_fields` (phase ACCESS_CONFIG). Success if the response status is 2xx or 3xx **and** a cookie named `session_cookie` exists in the jar **and** (if `verify_path` set) a GET of `verify_path` contains `post_login_marker`. Return False otherwise; never retry more than once; never log credentials.
- `cookies(role)` returns jar pairs; `forget(role)` clears them.
- Passwords are registered with the redactor when credentials are loaded.

## Tests
`tests/crawler/`: `test_html_extract.py` (malformed HTML, deeply nested tags, huge page, forms with/without CSRF field, upload form, javascript: links, relative/absolute/protocol-relative links), `test_crawler.py` (stub site: depth limit, url limit, loop, duplicate params collapse, off-origin links skipped and logged, logout link not requested, redirect to external not fetched, non-HTML), `test_auth.py` (stub login with cookie).
