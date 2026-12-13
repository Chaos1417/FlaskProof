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
from flaskproof.contracts.profile import ProtectedRoute
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt


class ForcedBrowsingDetector:
    detector_id = "forced_browsing"
    finding_classes = (FindingClass.FORCED_BROWSING,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        findings: list[Finding] = []
        logged_roles: set[str] = set(ctx.sessions.roles())
        for route in ctx.profile.protected_routes:
            if ctx.budget.exhausted(self.budget_phase):
                break
            if route.probe_role in route.allowed_roles:
                continue
            if route.probe_role != ROLE_ANONYMOUS and route.probe_role not in logged_roles:
                if not ctx.sessions.login(route.probe_role):
                    continue
                logged_roles.add(route.probe_role)
            finding = self._probe_route(ctx, surface.origin, route)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _get(
        self,
        ctx: DetectorContext,
        origin: Origin,
        path: str,
        role: str,
        purpose: RequestPurpose,
    ) -> HttpResult:
        cookies = () if role == ROLE_ANONYMOUS else ctx.sessions.cookies(role)
        return ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{path}",
                role=role,
                purpose=purpose,
                phase=self.budget_phase,
                cookies=cookies,
            )
        )

    def _probe_route(
        self,
        ctx: DetectorContext,
        origin: Origin,
        route: ProtectedRoute,
    ) -> Finding | None:
        anon_res = self._get(ctx, origin, route.path, ROLE_ANONYMOUS, RequestPurpose.CONTROL)
        if not anon_res.ok or route.marker in anon_res.text:
            return None
        first = self._get(ctx, origin, route.path, route.probe_role, RequestPurpose.PROBE)
        if not first.ok or route.marker not in first.text:
            return None
        if ctx.budget.exhausted(self.budget_phase):
            return None
        second = self._get(ctx, origin, route.path, route.probe_role, RequestPurpose.PROBE)
        if not second.ok or route.marker not in second.text:
            return None
        endpoint = Endpoint(
            role=route.probe_role,
            method=HttpMethod.GET,
            path=route.path,
            url=f"{origin.base_url}{route.path}",
        )
        evidence = Evidence(
            baseline_hash=digest_text(anon_res.text),
            probe_hashes=(digest_text(first.text), digest_text(second.text)),
            redacted_excerpt=make_excerpt(ctx, second.text, route.marker),
            notes=(f"probe_role={route.probe_role}",),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.FORCED_BROWSING,
            endpoint_or_target=endpoint,
            param="",
            sink="route",
            confidence=Confidence.CONFIRMED_BEHAVIOR,
            evidence=evidence,
        )
