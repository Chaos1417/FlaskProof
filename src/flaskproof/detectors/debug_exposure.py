from __future__ import annotations

import re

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
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt

_DEBUGGER_RE = re.compile(
    r"Werkzeug Debugger|Interactive Console|__debugger__|Console Locked",
    re.IGNORECASE,
)


def _find_debugger_marker(text: str) -> str | None:
    match = _DEBUGGER_RE.search(text)
    return match.group(0) if match is not None else None


class DebugExposureDetector:
    detector_id = "debug_exposure"
    finding_classes = (FindingClass.DEBUG_EXPOSED,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        missing_path = f"/{ctx.canaries.new_canary()}"
        if not self._control_clean(ctx, surface.origin, missing_path):
            return ()
        if not self._control_clean(ctx, surface.origin, "/"):
            return ()
        first = self._probe_console(ctx, surface.origin)
        if first is None or ctx.budget.exhausted(self.budget_phase):
            return ()
        second = self._probe_console(ctx, surface.origin)
        if second is None:
            return ()
        result, marker = second
        endpoint = Endpoint(
            role=ROLE_ANONYMOUS,
            method=HttpMethod.GET,
            path="/console",
            url=f"{surface.origin.base_url}/console",
        )
        evidence = Evidence(
            probe_hashes=(digest_text(first[0].text), digest_text(result.text)),
            redacted_excerpt=make_excerpt(ctx, result.text, marker),
            notes=(f"marker={marker}",),
        )
        return (
            build_finding(
                ctx,
                finding_class=FindingClass.DEBUG_EXPOSED,
                endpoint_or_target=endpoint,
                param="",
                sink="werkzeug_console",
                confidence=Confidence.CONFIRMED_BEHAVIOR,
                evidence=evidence,
            ),
        )

    def _control_clean(self, ctx: DetectorContext, origin: Origin, path: str) -> bool:
        if ctx.budget.exhausted(self.budget_phase):
            return False
        res = ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{path}",
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.CONTROL,
                phase=self.budget_phase,
            )
        )
        return res.ok and _find_debugger_marker(res.text) is None

    def _probe_console(self, ctx: DetectorContext, origin: Origin) -> tuple[HttpResult, str] | None:
        if ctx.budget.exhausted(self.budget_phase):
            return None
        res = ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}/console",
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
            )
        )
        if not res.ok or res.status != 200:
            return None
        marker = _find_debugger_marker(res.text)
        if marker is None:
            return None
        return res, marker
