from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urldefrag, urljoin, urlsplit

from bs4 import BeautifulSoup, Tag

from flaskproof.contracts.enums import HttpMethod, ParamLocation
from flaskproof.contracts.surface import Form, Parameter

_MAX_HTML_CHARS = 1024 * 1024
_MAX_LINKS = 200
_MAX_FORMS = 20
_MAX_FIELDS_PER_FORM = 50
_SKIPPED_INPUT_TYPES = frozenset({"submit", "button", "image", "reset"})
_CSRF_EXACT_NAMES = frozenset({"token", "authenticity_token", "_token"})
_CSRF_SUBSTRINGS = ("csrf", "xsrf")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExtractedPage:
    links: tuple[str, ...] = ()
    forms: tuple[Form, ...] = ()
    upload_urls: tuple[str, ...] = ()


def _resolve_http_url(page_url: str, raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        joined = urljoin(page_url, cleaned)
        defragged = urldefrag(joined).url
        parsed = urlsplit(defragged)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    return defragged


def _is_csrf_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in _CSRF_EXACT_NAMES:
        return True
    return any(sub in lowered for sub in _CSRF_SUBSTRINGS)


def _select_default(tag: Tag) -> str:
    options = tag.find_all("option")
    if not options:
        return ""
    chosen = next((opt for opt in options if opt.has_attr("selected")), options[0])
    if chosen.has_attr("value"):
        val = chosen.get("value")
        return str(val) if val is not None else ""
    return chosen.get_text()


def _extract_links(soup: BeautifulSoup, page_url: str) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    candidates: list[str] = []
    for tag in soup.find_all(["a", "area", "form"]):
        attr = "action" if tag.name == "form" else "href"
        raw = tag.get(attr)
        if isinstance(raw, str) and raw.strip():
            candidates.append(raw)
    for raw in candidates:
        resolved = _resolve_http_url(page_url, raw)
        if resolved is None or resolved in seen:
            continue
        seen.add(resolved)
        ordered.append(resolved)
        if len(ordered) >= _MAX_LINKS:
            break
    return tuple(ordered)


def _extract_form(tag: Tag, page_url: str) -> tuple[Form | None, str | None]:
    raw_method = str(tag.get("method") or "GET").strip().upper()
    if raw_method == "GET":
        method = HttpMethod.GET
    elif raw_method == "POST":
        method = HttpMethod.POST
    else:
        return None, None
    raw_action = str(tag.get("action") or "").strip()
    resolved_action = _resolve_http_url(page_url, raw_action) if raw_action else urldefrag(page_url).url
    if resolved_action is None:
        return None, None
    action_path = urlsplit(resolved_action).path or "/"
    enctype = str(tag.get("enctype") or "application/x-www-form-urlencoded").strip().lower()
    location = ParamLocation.QUERY if method is HttpMethod.GET else ParamLocation.FORM
    params: list[Parameter] = []
    has_csrf = False
    for field in tag.find_all(["input", "textarea", "select"]):
        input_type = str(field.get("type") or "text").strip().lower() if field.name == "input" else field.name
        if field.name == "input" and input_type == "file":
            return None, resolved_action
        name = field.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        if field.name == "input" and input_type in _SKIPPED_INPUT_TYPES:
            continue
        if field.name == "select":
            default_val = _select_default(field)
        elif field.name == "textarea":
            default_val = field.get_text()
        else:
            raw_val = field.get("value")
            default_val = str(raw_val) if raw_val is not None else ""
        hidden = field.name == "input" and input_type == "hidden"
        if hidden and _is_csrf_name(name):
            has_csrf = True
        params.append(
            Parameter(
                name=name,
                location=location,
                default_value=default_val,
                input_type=input_type,
                hidden=hidden,
            )
        )
        if len(params) >= _MAX_FIELDS_PER_FORM:
            break
    form = Form(
        action_path=action_path,
        method=method,
        enctype=enctype,
        parameters=tuple(params),
        has_csrf_field=has_csrf,
        mutating=method is HttpMethod.POST,
    )
    return form, None


def extract_page(html: str, page_url: str) -> ExtractedPage:
    capped = html[:_MAX_HTML_CHARS]
    try:
        soup = BeautifulSoup(capped, "html5lib")
    except Exception:
        return ExtractedPage()
    links = _extract_links(soup, page_url)
    forms: list[Form] = []
    uploads: list[str] = []
    for form_tag in soup.find_all("form"):
        if len(forms) >= _MAX_FORMS:
            break
        form, upload_url = _extract_form(form_tag, page_url)
        if upload_url is not None:
            uploads.append(upload_url)
        elif form is not None:
            forms.append(form)
    return ExtractedPage(links=links, forms=tuple(forms), upload_urls=tuple(uploads))
