from __future__ import annotations

from dataclasses import dataclass, field

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
ALLOWED_SCHEMES = frozenset({"http", "https"})
ROLE_ANONYMOUS = "anonymous"
USER_AGENT = "FlaskProof/1.0 (authorized-local-lab-scan)"
SENTINEL_REDIRECT_URL = "https://flaskproof-sentinel.invalid/qx7"
SENTINEL_CORS_ORIGIN = "https://flaskproof-sentinel.invalid"
CANARY_PREFIX = "qx7"
DESTRUCTIVE_PATH_PATTERN = (
    r"(?i)(^|/)(logout|signout|sign-out|log-out|delete|remove|destroy|drop|reset|upload|purge|wipe)"
    r"(/|\.|$)"
)

REDACTED_VALUE = "[REDACTED]"
REDACT_HEADER_NAMES = frozenset(
    {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key", "x-csrf-token"}
)
REDACT_NAME_SUBSTRINGS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "api_key",
    "api-key",
    "apikey",
    "csrf",
    "session",
    "cookie",
    "authorization",
)
REDACT_NAME_EXACT = frozenset({"sid", "lab_sid"})

SCAN_RESULT_FILE = "scan_result.json"
REPORT_JSON_FILE = "report.json"
REPORT_PDF_FILE = "report.pdf"
RULESET_FILE = "ruleset.json"
RETEST_FILE = "retest_results.json"
EVALUATION_FILE = "evaluation_report.json"
ACCESSORY_FILE = "accessory_results.json"


@dataclass(frozen=True, slots=True, kw_only=True)
class Origin:
    scheme: str
    host: str
    port: int

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.netloc}"


@dataclass(frozen=True, slots=True, kw_only=True)
class SafetyLimits:
    max_depth: int = 5
    max_urls: int = 100
    max_requests: int = 1000
    requests_per_second: float = 5.0
    timeout_seconds: float = 5.0
    max_response_bytes: int = 2 * 1024 * 1024
    wall_clock_seconds: int = 600
    max_redirect_hops: int = 3
    consecutive_error_abort: int = 3

    def clamp_to(self, ceiling: SafetyLimits) -> SafetyLimits:
        return SafetyLimits(
            max_depth=min(self.max_depth, ceiling.max_depth),
            max_urls=min(self.max_urls, ceiling.max_urls),
            max_requests=min(self.max_requests, ceiling.max_requests),
            requests_per_second=min(self.requests_per_second, ceiling.requests_per_second),
            timeout_seconds=min(self.timeout_seconds, ceiling.timeout_seconds),
            max_response_bytes=min(self.max_response_bytes, ceiling.max_response_bytes),
            wall_clock_seconds=min(self.wall_clock_seconds, ceiling.wall_clock_seconds),
            max_redirect_hops=min(self.max_redirect_hops, ceiling.max_redirect_hops),
            consecutive_error_abort=min(self.consecutive_error_abort, ceiling.consecutive_error_abort),
        )


HARD_LIMITS = SafetyLimits()


@dataclass(frozen=True, slots=True, kw_only=True)
class BudgetPlan:
    crawl: int = 250
    sqli: int = 400
    xss: int = 100
    injection_other: int = 80
    access_config: int = 120
    reserve: int = 50

    @property
    def total(self) -> int:
        return self.crawl + self.sqli + self.xss + self.injection_other + self.access_config + self.reserve


@dataclass(frozen=True, slots=True, kw_only=True)
class ScanConfig:
    target: Origin
    path_prefix: str = "/"
    limits: SafetyLimits = field(default_factory=SafetyLimits)
    budget_plan: BudgetPlan = field(default_factory=BudgetPlan)
    output_dir: str = "reports/out"
    profile_path: str | None = None
    auth_file: str | None = None
    enabled_detectors: tuple[str, ...] = ()
    include_stretch: bool = False
    authenticated: bool = False
    redact: bool = True
    raw_evidence: bool = False
    ai_summary: bool = False
    accessory: bool = False
    source_dir: str | None = None
    ca_file: str | None = None
