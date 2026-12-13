from __future__ import annotations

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
from flaskproof.contracts.profile import LoginFlow
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt


def _extract_set_cookie(result: HttpResult, cookie_name: str) -> str | None:
    for raw in result.header_all("Set-Cookie"):
        head = raw.split(";", 1)[0].strip()
        name, eq, value = head.partition("=")
        if eq and name.strip() == cookie_name and value.strip():
            return value.strip()
    return None


class SessionFixationDetector:
    detector_id = "session_fixation"
    finding_classes = (FindingClass.SESSION_FIXATION,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        findings: list[Finding] = []
        seen_paths: set[tuple[str, str]] = set()
        for flow in ctx.profile.logins:
            if ctx.budget.exhausted(self.budget_phase):
                break
            if not flow.verify_path or not flow.post_login_marker:
                continue
            key = (flow.login_path, flow.session_cookie)
            if key in seen_paths:
                continue
            finding = self._probe_flow(ctx, surface.origin, flow)
            if finding is not None:
                seen_paths.add(key)
                findings.append(finding)
        return tuple(findings)

    def _trial(
        self,
        ctx: DetectorContext,
        origin: Origin,
        flow: LoginFlow,
    ) -> tuple[str, str] | None:
        ctx.sessions.forget(ROLE_ANONYMOUS)
        ctx.sessions.forget(flow.role)
        pre_res = ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{flow.login_path}",
                role=flow.role,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
                cookies=(),
            )
        )
        if not pre_res.ok:
            return None
        pre = _extract_set_cookie(pre_res, flow.session_cookie)
        if pre is None:
            pre = dict(ctx.sessions.cookies(flow.role)).get(flow.session_cookie)
        if not pre:
            return None
        ctx.redactor.register_secret(pre)
        if not ctx.sessions.login(flow.role):
            return None
        post = dict(ctx.sessions.cookies(flow.role)).get(flow.session_cookie, "")
        if post:
            ctx.redactor.register_secret(post)
        if post != pre:
            return None
        replay_res = ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{flow.verify_path}",
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
                cookies=((flow.session_cookie, pre),),
            )
        )
        if not replay_res.ok or flow.post_login_marker not in replay_res.text:
            return None
        return digest_text(pre)[:12], replay_res.text

    def _probe_flow(
        self,
        ctx: DetectorContext,
        origin: Origin,
        flow: LoginFlow,
    ) -> Finding | None:
        first = self._trial(ctx, origin, flow)
        if first is None or ctx.budget.exhausted(self.budget_phase):
            return None
        second = self._trial(ctx, origin, flow)
        if second is None:
            return None
        endpoint = Endpoint(
            role=flow.role,
            method=HttpMethod.POST,
            path=flow.login_path,
            url=f"{origin.base_url}{flow.login_path}",
        )
        evidence = Evidence(
            baseline_hash=first[0],
            probe_hashes=(first[0], second[0]),
            redacted_excerpt=make_excerpt(ctx, second[1], flow.post_login_marker),
            notes=(f"pre_hash={first[0]}", f"repeat_hash={second[0]}"),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.SESSION_FIXATION,
            endpoint_or_target=endpoint,
            param=flow.session_cookie,
            sink="session_cookie",
            confidence=Confidence.CONFIRMED_BEHAVIOR,
            evidence=evidence,
        )
