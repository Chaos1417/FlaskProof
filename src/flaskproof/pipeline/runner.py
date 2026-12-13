from __future__ import annotations

from collections.abc import Sequence

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    HttpMethod,
    ScanStatus,
)
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.profile import Credentials, TargetProfile
from flaskproof.contracts.protocols import CanaryFactory, Clock, DetectorContext, SessionOps, Transport
from flaskproof.contracts.report import ScanResult, ScanStats, ScopeDenial
from flaskproof.contracts.scope import HARD_LIMITS, ROLE_ANONYMOUS, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.cookies import CookieJar
from flaskproof.core.errors import PhaseBudgetExhausted, ScanAborted, ScopeConfigError, WallClockExceeded
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.crawler.auth import SessionManager
from flaskproof.crawler.crawler import Crawler
from flaskproof.crawler.surface import SurfaceBuilder
from flaskproof.detectors.base import is_candidate_param
from flaskproof.oracle.oracle import ScanOracle
from flaskproof.pipeline.selection import build_plan
from flaskproof.scoring.assign import assign_scores

_RANK = {
    Confidence.CONFIRMED_BEHAVIOR: 4,
    Confidence.CONFIRMED_UNSAFE_CONTEXT: 4,
    Confidence.POLICY_OBSERVATION: 3,
    Confidence.PROBABLE: 2,
    Confidence.INCONCLUSIVE: 1,
}


class ScanRunner:
    def __init__(
        self,
        config: ScanConfig,
        profile: TargetProfile,
        credentials: Sequence[Credentials],
        *,
        clock: Clock,
        canaries: CanaryFactory,
        transport: Transport | None = None,
    ) -> None:
        self._config = config
        self._profile = profile
        self._credentials = tuple(credentials)
        self._clock = clock
        self._canaries = canaries
        self._transport_override = transport

    def _scope_check(self, guard: ScopeGuard) -> ScopeDenial | None:
        decision = guard.check(self._config.target.base_url, HttpMethod.GET)
        if decision.allowed:
            return None
        raise ScopeConfigError(decision.detail)

    def _crawl(self, transport: Transport, guard: ScopeGuard, sessions: SessionOps) -> SurfaceMap:
        crawler = Crawler(transport, guard, self._config, self._clock)
        builder = SurfaceBuilder()
        aggregate = CrawlStats()
        try:
            anonymous = crawler.crawl(ROLE_ANONYMOUS, ("/",))
            aggregate = anonymous.stats
            for endpoint in anonymous.endpoints:
                builder.add(endpoint)
        except PhaseBudgetExhausted:
            aggregate = CrawlStats(stopped_by="budget")
        except WallClockExceeded:
            aggregate = CrawlStats(stopped_by="wall_clock")
        if self._config.authenticated:
            for flow in sorted(self._profile.logins, key=lambda item: item.role):
                try:
                    if sessions.login(flow.role):
                        authenticated = crawler.crawl(flow.role, ("/",))
                        aggregate = authenticated.stats
                        for endpoint in authenticated.endpoints:
                            builder.add(endpoint)
                except (PhaseBudgetExhausted, WallClockExceeded):
                    continue
        return builder.build(self._config.target, aggregate)

    def _deduplicate(self, findings: Sequence[Finding]) -> tuple[Finding, ...]:
        kept: dict[str, Finding] = {}
        for finding in findings:
            current = kept.get(finding.fingerprint)
            if current is None or _RANK[finding.confidence] > _RANK[current.confidence]:
                kept[finding.fingerprint] = finding
        ordered = sorted(
            kept.values(),
            key=lambda finding: (
                finding.finding_class.value,
                finding.path,
                finding.param,
                finding.sink,
            ),
        )
        return tuple(ordered)

    def run(self) -> ScanResult:
        limits = self._config.limits.clamp_to(HARD_LIMITS)
        redactor = SecretRedactor()
        for credential in self._credentials:
            redactor.register_secret(credential.password)
            redactor.register_secret(credential.username)
        guard = ScopeGuard(self._config.target, self._config.path_prefix, self._profile)
        self._scope_check(guard)
        jar = CookieJar()
        budget = BudgetTracker(limits, self._config.budget_plan, self._clock)
        limiter = TokenBucket(limits.requests_per_second, self._clock)
        if self._transport_override is not None:
            transport = self._transport_override
        else:
            transport = GuardedTransport(
                self._config.target,
                guard,
                budget,
                limiter,
                jar,
                redactor,
                self._clock,
                limits,
                self._config.ca_file,
            )
        oracle = ScanOracle(transport, redactor, self._profile, default_phase=BudgetPhase.CRAWL)
        sessions = SessionManager(transport, self._profile, self._credentials, redactor, self._config.target, jar)
        surface = self._crawl(transport, guard, sessions)
        scan_id = f"scan-{self._clock.now_iso()}-{self._canaries.new_canary()}".replace(":", "-")
        context = DetectorContext(
            scan_id=scan_id,
            config=self._config,
            profile=self._profile,
            oracle=oracle,
            sessions=sessions,
            budget=budget,
            clock=self._clock,
            canaries=self._canaries,
            redactor=redactor,
        )
        plan = build_plan(self._config)
        findings: list[Finding] = []
        notes: list[str] = []
        limits_hit = False
        aborted_status: ScanStatus | None = None
        confirmed_error_params: set[tuple[str, str]] = set()
        unstable: set[str] = set()
        for endpoint in sorted(surface.endpoints, key=lambda item: item.key):
            try:
                baseline = oracle.baseline(endpoint)
            except PhaseBudgetExhausted:
                limits_hit = True
                baseline = None
            if baseline is not None and not baseline.record.stable and endpoint.key not in unstable:
                unstable.add(endpoint.key)
                notes.append(f"unstable baseline: {endpoint.key}")
            for param in sorted(endpoint.parameters, key=lambda item: item.name):
                if not is_candidate_param(param):
                    continue
                for detector in plan.param:
                    if detector.detector_id == "sqli_boolean" and (endpoint.key, param.name) in confirmed_error_params:
                        continue
                    try:
                        detected = detector.run(context, endpoint, param)
                        for finding in detected:
                            findings.append(finding)
                            if detector.detector_id == "sqli_error":
                                confirmed_error_params.add((endpoint.key, param.name))
                    except PhaseBudgetExhausted:
                        limits_hit = True
                        continue
                    except WallClockExceeded:
                        limits_hit = True
                        break
                    except ScanAborted as exc:
                        aborted_status = exc.status
                        break
                    except Exception as exc:
                        notes.append(f"detector {detector.detector_id} failed: {type(exc).__name__}")
                if aborted_status is not None:
                    break
            if aborted_status is not None:
                break
        for profile_detector in plan.profile:
            try:
                findings.extend(profile_detector.run(context, surface))
            except PhaseBudgetExhausted:
                limits_hit = True
            except WallClockExceeded:
                limits_hit = True
            except ScanAborted as exc:
                aborted_status = exc.status
            except Exception as exc:
                notes.append(f"detector {profile_detector.detector_id} failed: {type(exc).__name__}")
        for passive_detector in plan.passive:
            try:
                findings.extend(passive_detector.inspect(context, oracle.observations()))
            except Exception as exc:
                notes.append(f"detector {passive_detector.detector_id} failed: {type(exc).__name__}")
        deduplicated = self._deduplicate(findings)
        scored = assign_scores(deduplicated)
        if aborted_status is not None:
            status = aborted_status
        elif limits_hit:
            status = ScanStatus.COMPLETED_WITH_LIMITS
        else:
            status = ScanStatus.COMPLETED
        scope_denials = getattr(transport, "denials", ())
        stats = ScanStats(
            requests_sent=budget.sent,
            urls_crawled=surface.stats.urls_visited,
            endpoints_tested=len(surface.endpoints),
            parameters_tested=sum(len(endpoint.parameters) for endpoint in surface.endpoints),
            scope_denials=len(scope_denials),
            elapsed_seconds=budget.elapsed(),
            requests_by_phase=budget.by_phase(),
        )
        return ScanResult(
            scan_id=scan_id,
            status=status,
            target=self._config.target,
            started_at=self._clock.now_iso(),
            finished_at=self._clock.now_iso(),
            limits=limits,
            enabled_detectors=tuple(detector.detector_id for detector in plan.param)
            + tuple(detector.detector_id for detector in plan.profile)
            + tuple(detector.detector_id for detector in plan.passive),
            findings=scored,
            stats=stats,
            crawl=surface.stats,
            scope_denials=tuple(scope_denials),
            notes=tuple(notes),
        )
