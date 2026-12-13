from __future__ import annotations

from collections.abc import Sequence

from flaskproof.contracts.enums import BudgetPhase, HttpMethod, RequestPurpose
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.profile import Credentials, LoginFlow, TargetProfile
from flaskproof.contracts.protocols import Redactor, Transport
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.core.cookies import CookieJar
from flaskproof.core.urlcanon import build_url
from flaskproof.crawler.html_extract import extract_page


class SessionManager:
    def __init__(
        self,
        transport: Transport,
        profile: TargetProfile,
        credentials: Sequence[Credentials],
        redactor: Redactor,
        origin: Origin | None = None,
        jar: CookieJar | None = None,
    ) -> None:
        self._transport = transport
        self._profile = profile
        self._redactor = redactor
        self._origin = origin if origin is not None else getattr(transport, "_origin", None)
        if jar is not None:
            self._jar = jar
        else:
            transport_jar = getattr(transport, "_jar", None)
            self._jar = transport_jar if isinstance(transport_jar, CookieJar) else CookieJar()
        self._flows: dict[str, LoginFlow] = {flow.role: flow for flow in profile.logins}
        self._creds: dict[str, Credentials] = {}
        for cred in credentials:
            if cred.password:
                self._redactor.register_secret(cred.password)
            self._creds[cred.role] = cred
        self._logged_in: list[str] = []

    def _url_for(self, path: str) -> str:
        if self._origin is not None:
            return build_url(self._origin, path)
        return path

    def roles(self) -> tuple[str, ...]:
        return (ROLE_ANONYMOUS, *self._logged_in)

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return self._jar.pairs(role)

    def forget(self, role: str) -> None:
        self._jar.forget(role)
        if role in self._logged_in:
            self._logged_in.remove(role)

    def _hidden_fields_for_login(self, html: str, page_url: str) -> list[tuple[str, str]]:
        page = extract_page(html, page_url)
        for form in page.forms:
            if any(p.input_type == "password" for p in form.parameters):
                return [(p.name, p.default_value) for p in form.parameters if p.hidden]
        return []

    def login(self, role: str) -> bool:
        flow = self._flows.get(role)
        cred = self._creds.get(role)
        if flow is None or cred is None:
            return False
        if role in self._logged_in:
            self.forget(role)
        login_url = self._url_for(flow.login_path)
        get_res = self._transport.send(
            HttpRequest(
                method=HttpMethod.GET,
                url=login_url,
                role=role,
                purpose=RequestPurpose.CRAWL,
                phase=BudgetPhase.ACCESS_CONFIG,
            )
        )
        if not get_res.ok:
            return False
        set_cookies = get_res.header_all("Set-Cookie")
        if set_cookies:
            self._jar.update(role, set_cookies)
        hidden = self._hidden_fields_for_login(get_res.text, login_url)
        reserved = {flow.username_field, flow.password_field}
        form_pairs: list[tuple[str, str]] = [
            (k, v) for k, v in hidden if k not in reserved
        ]
        form_pairs.append((flow.username_field, cred.username))
        form_pairs.append((flow.password_field, cred.password))
        for k, v in flow.extra_fields:
            if k not in reserved:
                form_pairs.append((k, v))

        post_res = self._transport.send(
            HttpRequest(
                method=HttpMethod.POST,
                url=login_url,
                form=tuple(form_pairs),
                role=role,
                purpose=RequestPurpose.CRAWL,
                phase=BudgetPhase.ACCESS_CONFIG,
                cookies=self._jar.pairs(role),
            )
        )
        if not post_res.ok or not (200 <= post_res.status < 400):
            self.forget(role)
            return False
        post_cookies = post_res.header_all("Set-Cookie")
        if post_cookies:
            self._jar.update(role, post_cookies)
        if self._jar.get(role, flow.session_cookie) is None:
            self.forget(role)
            return False
        if flow.verify_path:
            verify_url = self._url_for(flow.verify_path)
            verify_res = self._transport.send(
                HttpRequest(
                    method=HttpMethod.GET,
                    url=verify_url,
                    role=role,
                    purpose=RequestPurpose.CRAWL,
                    phase=BudgetPhase.ACCESS_CONFIG,
                    cookies=self._jar.pairs(role),
                )
            )
            if not verify_res.ok or flow.post_login_marker not in verify_res.text:
                self.forget(role)
                return False
        if role not in self._logged_in:
            self._logged_in.append(role)
        return True
