from enum import IntEnum, StrEnum, unique


@unique
class FindingClass(StrEnum):
    SQLI_ERROR = "sqli_error"
    SQLI_BOOLEAN = "sqli_boolean"
    SQLI_TIME = "sqli_time"
    XSS_REFLECTED = "xss_reflected"
    XSS_STORED = "xss_stored"
    OPEN_REDIRECT = "open_redirect"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_ECHO = "command_echo"
    CSRF = "csrf"
    IDOR = "idor"
    FORCED_BROWSING = "forced_browsing"
    SESSION_FIXATION = "session_fixation"
    SECURITY_HEADER = "security_header"
    COOKIE_FLAG = "cookie_flag"
    CORS_MISCONFIG = "cors_misconfig"
    DEBUG_EXPOSED = "debug_exposed"
    ERROR_LEAK = "error_leak"


@unique
class Confidence(StrEnum):
    CONFIRMED_BEHAVIOR = "confirmed_behavior"
    CONFIRMED_UNSAFE_CONTEXT = "confirmed_unsafe_context"
    POLICY_OBSERVATION = "policy_observation"
    PROBABLE = "probable"
    INCONCLUSIVE = "inconclusive"


CONFIRMED_TIERS = frozenset({Confidence.CONFIRMED_BEHAVIOR, Confidence.CONFIRMED_UNSAFE_CONTEXT})


@unique
class CoverageLevel(StrEnum):
    DETECTED = "Detected"
    GUIDED = "Guided"
    OUT = "Out"


@unique
class Tier(StrEnum):
    CORE = "core"
    STRETCH = "stretch"


@unique
class OwaspId(StrEnum):
    A01 = "A01:2025"
    A02 = "A02:2025"
    A03 = "A03:2025"
    A04 = "A04:2025"
    A05 = "A05:2025"
    A06 = "A06:2025"
    A07 = "A07:2025"
    A08 = "A08:2025"
    A09 = "A09:2025"
    A10 = "A10:2025"


@unique
class Severity(StrEnum):
    NONE = "None"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


@unique
class PolicyRating(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"


@unique
class HttpMethod(StrEnum):
    GET = "GET"
    POST = "POST"


@unique
class RequestPurpose(StrEnum):
    CRAWL = "crawl"
    BASELINE = "baseline"
    PROBE = "probe"
    CONTROL = "control"
    POSITIVE_CONTROL = "positive_control"
    RESET = "reset"
    RETEST_ATTACK = "retest_attack"
    RETEST_BENIGN = "retest_benign"


@unique
class BudgetPhase(StrEnum):
    CRAWL = "crawl"
    SQLI = "sqli"
    XSS = "xss"
    INJECTION_OTHER = "injection_other"
    ACCESS_CONFIG = "access_config"
    RESERVE = "reserve"
    RETEST = "retest"


@unique
class ParamLocation(StrEnum):
    QUERY = "query"
    FORM = "form"
    PATH_SEGMENT = "path_segment"
    HEADER = "header"
    COOKIE = "cookie"
    NONE = "none"


@unique
class ScopeCode(StrEnum):
    ALLOWED = "allowed"
    MALFORMED_URL = "malformed_url"
    CONTROL_CHARS = "control_chars"
    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    HOST_NOT_LITERAL_LOOPBACK = "host_not_literal_loopback"
    HOST_NOT_ALLOWLISTED = "host_not_allowlisted"
    PORT_NOT_ALLOWED = "port_not_allowed"
    USERINFO_PRESENT = "userinfo_present"
    FRAGMENT_PRESENT = "fragment_present"
    OFF_ORIGIN = "off_origin"
    PATH_OUTSIDE_PREFIX = "path_outside_prefix"
    REDIRECT_HOP_LIMIT = "redirect_hop_limit"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    MUTATION_NOT_ALLOWLISTED = "mutation_not_allowlisted"
    DESTRUCTIVE_PATH = "destructive_path"
    GUARD_ERROR = "guard_error"


@unique
class SkipReason(StrEnum):
    SCOPE_DENIED = "scope_denied"
    DESTRUCTIVE_PATH = "destructive_path"
    DEPTH_LIMIT = "depth_limit"
    URL_LIMIT = "url_limit"
    PARSE_ERROR = "parse_error"
    DUPLICATE = "duplicate"
    NON_HTML = "non_html"
    MUTATION_NOT_ALLOWLISTED = "mutation_not_allowlisted"
    UPLOAD_FORM = "upload_form"


@unique
class TransportErrorKind(StrEnum):
    TIMEOUT = "timeout"
    CONNECTION = "connection"
    PROTOCOL = "protocol"
    SCOPE_DENIED = "scope_denied"
    UNSUPPORTED_ENCODING = "unsupported_encoding"


@unique
class ScanStatus(StrEnum):
    COMPLETED = "completed"
    COMPLETED_WITH_LIMITS = "completed_with_limits"
    ABORTED_SCOPE_FAILURE = "aborted_scope_failure"
    ABORTED_TRANSPORT_FAILURE = "aborted_transport_failure"
    ABORTED_OPERATOR = "aborted_operator"


@unique
class MitigationStatus(StrEnum):
    MITIGATED_FOR_TESTED_CASES = "MITIGATED_FOR_TESTED_CASES"
    PARTIAL = "PARTIAL"
    REGRESSION = "REGRESSION"
    NOT_MITIGATED = "NOT_MITIGATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@unique
class RuleKind(StrEnum):
    BLOCK_PATTERN = "block_pattern"
    ALLOW_PATTERN = "allow_pattern"
    REQUIRE_SAME_ORIGIN = "require_same_origin"
    DENY_PATH = "deny_path"
    ADD_RESPONSE_HEADERS = "add_response_headers"
    REWRITE_COOKIE_FLAGS = "rewrite_cookie_flags"
    OVERRIDE_CORS = "override_cors"
    GENERIC_ERROR_BODY = "generic_error_body"


@unique
class CaseKind(StrEnum):
    ATTACK_ORIGINAL = "attack_original"
    ATTACK_VARIANT = "attack_variant"
    BENIGN = "benign"
    BENIGN_TRICKY = "benign_tricky"


@unique
class HardenedStatus(StrEnum):
    FIXED = "fixed"
    REMAINING = "remaining"


@unique
class ExitCode(IntEnum):
    OK = 0
    USAGE = 2
    SCOPE_ABORT = 3
    TRANSPORT_ABORT = 4
    CRITERIA_FAILED = 5
    INTERNAL = 70
