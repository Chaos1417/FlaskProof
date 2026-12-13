from __future__ import annotations

from typing import cast

from flaskproof.contracts.enums import FindingClass
from flaskproof.contracts.protocols import ParamDetector, PassiveDetector, ProfileDetector
from flaskproof.contracts.scope import ScanConfig
from flaskproof.detectors.command_echo import CommandEchoDetector
from flaskproof.detectors.cookie_flags import CookieFlagsDetector
from flaskproof.detectors.cors import CorsDetector
from flaskproof.detectors.csrf import CsrfDetector
from flaskproof.detectors.debug_exposure import DebugExposureDetector
from flaskproof.detectors.error_leak import ErrorLeakDetector
from flaskproof.detectors.forced_browsing import ForcedBrowsingDetector
from flaskproof.detectors.idor import IdorDetector
from flaskproof.detectors.open_redirect import OpenRedirectDetector
from flaskproof.detectors.path_traversal import PathTraversalDetector
from flaskproof.detectors.security_headers import SecurityHeadersDetector
from flaskproof.detectors.session_fixation import SessionFixationDetector
from flaskproof.detectors.sqli_boolean import SqliBooleanDetector
from flaskproof.detectors.sqli_error import SqliErrorDetector
from flaskproof.detectors.xss_reflected import XssReflectedDetector
from flaskproof.detectors.xss_stored import XssStoredDetector

SQLI_ERROR = SqliErrorDetector()
SQLI_BOOLEAN = SqliBooleanDetector()
XSS_REFLECTED = XssReflectedDetector()
OPEN_REDIRECT = OpenRedirectDetector()
PATH_TRAVERSAL = PathTraversalDetector()
COMMAND_ECHO = CommandEchoDetector()
XSS_STORED = XssStoredDetector()
CSRF = CsrfDetector()
IDOR = IdorDetector()
FORCED_BROWSING = ForcedBrowsingDetector()
SESSION_FIXATION = SessionFixationDetector()
SECURITY_HEADERS = SecurityHeadersDetector()
COOKIE_FLAGS = CookieFlagsDetector()
CORS = CorsDetector()
DEBUG_EXPOSURE = DebugExposureDetector()
ERROR_LEAK = ErrorLeakDetector()

CORE_DETECTORS = (
    SQLI_ERROR,
    SQLI_BOOLEAN,
    XSS_REFLECTED,
    OPEN_REDIRECT,
    PATH_TRAVERSAL,
    CSRF,
    IDOR,
    FORCED_BROWSING,
    SESSION_FIXATION,
    CORS,
    DEBUG_EXPOSURE,
    ERROR_LEAK,
    SECURITY_HEADERS,
    COOKIE_FLAGS,
)
STRETCH_DETECTORS: tuple[ProfileDetector | ParamDetector | PassiveDetector, ...] = (
    cast(ProfileDetector | ParamDetector | PassiveDetector, COMMAND_ECHO),
    cast(ProfileDetector | ParamDetector | PassiveDetector, XSS_STORED),
)


def select_detectors(config: ScanConfig) -> tuple[ProfileDetector | ParamDetector | PassiveDetector, ...]:
    enabled = frozenset(config.enabled_detectors)
    selected: list[ProfileDetector | ParamDetector | PassiveDetector] = []
    for detector in CORE_DETECTORS:
        if not enabled or detector.detector_id in enabled:
            selected.append(cast(ProfileDetector | ParamDetector | PassiveDetector, detector))
    if config.include_stretch:
        selected.extend(STRETCH_DETECTORS)
    return tuple(selected)


def detector_finding_classes() -> tuple[FindingClass, ...]:
    values: set[FindingClass] = set()
    for detector in (*CORE_DETECTORS, *STRETCH_DETECTORS):
        values.update(detector.finding_classes)
    return tuple(sorted(values, key=lambda value: value.value))
