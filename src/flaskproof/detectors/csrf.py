from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import digest_text
from flaskproof.contracts.profile import CsrfTarget
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt

_EXACT_TOKEN_NAMES = frozenset({"token", "authenticity_token", "_token"})
_TOKEN_SUBSTRINGS = ("csrf", "xsrf")


def _is_token_name(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _EXACT_TOKEN_NAMES:
        return True
    return any(part in lowered for part in _TOKEN_SUBSTRINGS)


def _form_action_path(form: Tag, form_url: str) -> str:
    raw_action = form.get("action")
    action = raw_action.strip() if isinstance(raw_action, str) else ""
    resolved = urljoin(form_url, action) if action else form_url
    return urlsplit(resolved).path or "/"


def _extract_csrf_token(html: str, form_url: str, action_path: str) -> tuple[str | None, str]:
    try:
        soup = BeautifulSoup(html, "html5lib")
    except Exception:
        return None, ""
    for form in soup.find_all("form"):
        if not isinstance(form, Tag):
            continue
        if _form_action_path(form, form_url) != action_path:
            continue
        for inp in form.find_all("input"):
            if not isinstance(inp, Tag):
                continue
            input_type = str(inp.get("type") or "").strip().lower()
            name = str(inp.get("name") or "").strip()
            if input_type == "hidden" and name and _is_token_name(name):
                value = str(inp.get("value") or "")
                return name, value
    return None, ""


class CsrfDetector:
    detector_id = "csrf"
    finding_classes = (FindingClass.CSRF,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase) or ctx.profile.reset is None:
            return ()
        findings: list[Finding] = []
        logged_roles: set[str] = set(ctx.sessions.roles())
        for target in ctx.profile.csrf_targets:
            if ctx.budget.exhausted(self.budget_phase):
                break
            if target.role not in logged_roles:
                if not ctx.sessions.login(target.role):
                    continue
                logged_roles.add(target.role)
            finding = self._probe_target(ctx, surface.origin, target)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _get(self, ctx: DetectorContext, origin: Origin, path: str, role: str, purpose: RequestPurpose) -> HttpResult:
        return ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{path}",
                role=role,
                purpose=purpose,
                phase=self.budget_phase,
                cookies=ctx.sessions.cookies(role),
            )
        )

    def _post(
        self,
        ctx: DetectorContext,
        origin: Origin,
        path: str,
        role: str,
        form_pairs: tuple[tuple[str, str], ...],
        purpose: RequestPurpose,
    ) -> HttpResult:
        return ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.POST,
                url=f"{origin.base_url}{path}",
                form=form_pairs,
                role=role,
                purpose=purpose,
                phase=self.budget_phase,
                cookies=ctx.sessions.cookies(role),
            )
        )

    def _reset(self, ctx: DetectorContext, origin: Origin) -> None:
        reset_endpoint = ctx.profile.reset
        if reset_endpoint is None or ctx.budget.exhausted(self.budget_phase):
            return
        ctx.oracle.fetch(
            HttpRequest(
                method=reset_endpoint.method,
                url=f"{origin.base_url}{reset_endpoint.path}",
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.RESET,
                phase=self.budget_phase,
            )
        )

    def _submit_and_verify(
        self,
        ctx: DetectorContext,
        origin: Origin,
        target: CsrfTarget,
        form_pairs: tuple[tuple[str, str], ...],
        marker: str,
        purpose: RequestPurpose,
    ) -> HttpResult | None:
        post_res = self._post(ctx, origin, target.action_path, target.role, form_pairs, purpose)
        if not post_res.ok:
            return None
        verify_res = self._get(ctx, origin, target.verify_path, target.role, purpose)
        if not verify_res.ok or marker not in verify_res.text:
            return None
        return verify_res

    def _probe_target(self, ctx: DetectorContext, origin: Origin, target: CsrfTarget) -> Finding | None:
        form_res = self._get(ctx, origin, target.form_path, target.role, RequestPurpose.PROBE)
        if not form_res.ok:
            return None
        token_field, token_value = _extract_csrf_token(
            form_res.text,
            f"{origin.base_url}{target.form_path}",
            target.action_path,
        )
        if token_value:
            ctx.redactor.register_secret(token_value)
        marker1 = f"{target.verify_marker_prefix}{ctx.canaries.new_canary()}"
        control_pairs: tuple[tuple[str, str], ...] = (
            ((target.field_name, marker1), (token_field, token_value))
            if token_field is not None
            else ((target.field_name, marker1),)
        )
        control_res = self._submit_and_verify(
            ctx, origin, target, control_pairs, marker1, RequestPurpose.POSITIVE_CONTROL
        )
        self._reset(ctx, origin)
        if control_res is None:
            return None

        marker2 = f"{target.verify_marker_prefix}{ctx.canaries.new_canary()}"
        trial1_res = self._submit_and_verify(
            ctx, origin, target, ((target.field_name, marker2),), marker2, RequestPurpose.PROBE
        )
        self._reset(ctx, origin)

        marker3 = f"{target.verify_marker_prefix}{ctx.canaries.new_canary()}"
        wrong_field = token_field or "csrf_token"
        wrong_value = "0" * len(token_value) if token_field is not None and token_value else "0" * 16
        trial2_res = self._submit_and_verify(
            ctx,
            origin,
            target,
            ((target.field_name, marker3), (wrong_field, wrong_value)),
            marker3,
            RequestPurpose.PROBE,
        )
        self._reset(ctx, origin)

        winning_res = trial1_res or trial2_res
        winning_marker = marker2 if trial1_res is not None else marker3
        if winning_res is None:
            return None

        endpoint = Endpoint(
            role=target.role,
            method=HttpMethod.POST,
            path=target.action_path,
            url=f"{origin.base_url}{target.action_path}",
        )
        token_present = "true" if token_field is not None else "false"
        evidence = Evidence(
            baseline_hash=digest_text(control_res.text),
            probe_hashes=(digest_text(winning_res.text),),
            canary=winning_marker,
            redacted_excerpt=make_excerpt(ctx, winning_res.text, winning_marker),
            notes=(f"token_field_present={token_present}",),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.CSRF,
            endpoint_or_target=endpoint,
            param=target.field_name,
            sink="state_change",
            confidence=Confidence.CONFIRMED_BEHAVIOR,
            evidence=evidence,
        )
