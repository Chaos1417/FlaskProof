from __future__ import annotations

import hashlib
import re

from flaskproof.contracts.enums import FindingClass

_NUMERIC_SEGMENT = re.compile(r"^[0-9]+$")
_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _sha256(parts: list[str]) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def compute_fingerprint(
    *, finding_class: FindingClass, method: str, path: str, param: str, sink: str
) -> str:
    return _sha256([finding_class.value, method.upper(), path, param, sink])


def compute_finding_id(
    *, scan_id: str, finding_class: FindingClass, method: str, path: str, param: str, sink: str
) -> str:
    return _sha256([scan_id, finding_class.value, method.upper(), path, param, sink])


def compute_patch_id(fingerprint: str) -> str:
    return "vp_" + fingerprint[:12]


def digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def path_shape(path: str) -> str:
    if path == "/":
        return path
    parts = path.split("/")
    shaped = []
    for segment in parts:
        if _NUMERIC_SEGMENT.match(segment):
            shaped.append("{n}")
        elif _UUID_SEGMENT.match(segment):
            shaped.append("{uuid}")
        else:
            shaped.append(segment)
    return "/".join(shaped)
