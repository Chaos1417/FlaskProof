from __future__ import annotations

from bs4 import BeautifulSoup

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.profile import StoredXssTarget
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt
from flaskproof.detectors.payloads import XSS_BREAKOUTS, format_xss

_STORED_BREAKOUT = dict(XSS_BREAKOUTS)["html_text"]
BLOCK_STATUSES = frozenset({403, 406, 429, 501})


class XssStoredDetector:
    detector_id = "xss_stored"
    finding_classes = (FindingClass.XSS_STORED,)
    budget_phase = BudgetPhase.INJECTION_OTHER

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        findings: list[Finding] = []
        for target in ctx.profile.stored_xss_targets:
            finding = self._probe_target(ctx, surface.origin, target)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _trial(self, ctx: DetectorContext, origin: Origin, target: StoredXssTarget) -> tuple[str, str] | None:
        if not ctx.sessions.login(target.poster_role) or not ctx.sessions.login(target.viewer_role):
            return None
        if ctx.budget.exhausted(self.budget_phase):
            return None
        canary = ctx.canaries.new_canary()
        payload = format_xss(_STORED_BREAKOUT, canary)
        post = HttpRequest(
            method=HttpMethod.POST,
            url=f"{origin.base_url}{target.post_path}",
            form=((target.field_name, payload),),
            role=target.poster_role,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
            cookies=ctx.sessions.cookies(target.poster_role),
        )
        post_result = ctx.oracle.fetch(post)
        if not post_result.ok or post_result.status in BLOCK_STATUSES:
            return None
        view = HttpRequest(
            method=HttpMethod.GET,
            url=f"{origin.base_url}{target.display_path}",
            role=target.viewer_role,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
            cookies=ctx.sessions.cookies(target.viewer_role),
        )
        view_result = ctx.oracle.fetch(view)
        if not view_result.ok or view_result.status in BLOCK_STATUSES:
            return None
        try:
            soup = BeautifulSoup(view_result.text, "html5lib")
        except Exception:
            return None
        if soup.find(canary.lower()) is None:
            return None
        return canary, view_result.text

    def _reset(self, ctx: DetectorContext, origin: Origin) -> None:
        reset_endpoint = ctx.profile.reset
        if reset_endpoint is None or ctx.budget.exhausted(BudgetPhase.RESERVE):
            return
        ctx.oracle.fetch(
            HttpRequest(
                method=reset_endpoint.method,
                url=f"{origin.base_url}{reset_endpoint.path}",
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.RESET,
                phase=BudgetPhase.RESERVE,
            )
        )

    def _probe_target(
        self,
        ctx: DetectorContext,
        origin: Origin,
        target: StoredXssTarget,
    ) -> Finding | None:
        if ctx.profile.reset is None or ctx.budget.exhausted(self.budget_phase):
            return None
        first = self._trial(ctx, origin, target)
        self._reset(ctx, origin)
        if first is None:
            return None
        second = self._trial(ctx, origin, target)
        self._reset(ctx, origin)
        if second is None:
            return None
        endpoint = Endpoint(
            role=target.poster_role,
            method=HttpMethod.POST,
            path=target.post_path,
            url=f"{origin.base_url}{target.post_path}",
        )
        evidence = Evidence(
            canary=second[0],
            context="html_text",
            redacted_excerpt=make_excerpt(ctx, second[1], second[0]),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.XSS_STORED,
            endpoint_or_target=endpoint,
            param=target.field_name,
            sink="html_text",
            confidence=Confidence.CONFIRMED_UNSAFE_CONTEXT,
            evidence=evidence,
        )