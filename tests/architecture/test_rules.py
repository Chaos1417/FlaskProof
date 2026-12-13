from __future__ import annotations

import ast
import io
import re
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "flaskproof"
LAB = ROOT / "lab"
MAX_LINES = 250
ALLOWED_COMMENT = re.compile(r"^#\s*(noqa|type:|pragma:|fmt:|!)")

LAYERS: dict[str, set[str]] = {
    "contracts": set(),
    "core": {"contracts"},
    "crawler": {"contracts", "core"},
    "oracle": {"contracts", "core"},
    "detectors": {"contracts", "core"},
    "scoring": {"contracts"},
    "pipeline": {"contracts", "core", "crawler", "oracle", "detectors", "scoring"},
    "report": {"contracts", "core"},
    "defense": {"contracts", "core"},
    "accessory": {"contracts", "core"},
    "evaluation": {"contracts", "core"},
    "commands": {
        "contracts", "core", "crawler", "oracle", "detectors", "scoring",
        "pipeline", "report", "defense", "accessory", "evaluation",
    },
}

THIRD_PARTY_AREAS: dict[str, set[str]] = {
    "bs4": {"crawler", "detectors", "oracle"},
    "html5lib": {"crawler", "detectors", "oracle"},
    "reportlab": {"report"},
}
BANNED_EVERYWHERE = {
    "requests", "httpx", "aiohttp", "urllib3", "selenium", "playwright", "lxml", "scrapy",
    "cvss", "dotenv", "mechanize", "pycurl", "sqlmap", "pytest_httpserver",
}
LAB_ONLY = {"flask", "werkzeug", "jinja2", "markupsafe"}
BANNED_CALLS = {"eval", "exec", "compile", "__import__"}
STUB_MARKERS = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b|NotImplementedError|\bplaceholder\b", re.I)


def py_files(base: Path) -> list[Path]:
    return sorted(p for p in base.rglob("*.py") if "__pycache__" not in p.parts) if base.exists() else []


def top_modules(tree: ast.AST) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(a.name, a.name.split(".")[0]) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.module, node.module.split(".")[0]))
    return found


def area_of(path: Path) -> str:
    rel = path.relative_to(SRC)
    return rel.parts[0] if len(rel.parts) > 1 else "_top"


SRC_FILES = py_files(SRC)
ALL_FILES = SRC_FILES + py_files(LAB)


@pytest.mark.parametrize("path", SRC_FILES + py_files(LAB), ids=lambda p: str(p.relative_to(ROOT)))
def test_file_length(path: Path) -> None:
    assert len(path.read_text(encoding="utf-8").splitlines()) <= MAX_LINES


@pytest.mark.parametrize("path", ALL_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_no_stub_markers_or_noisy_comments(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not STUB_MARKERS.search(text), "stub marker found"
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            assert ALLOWED_COMMENT.match(tok.string), f"inline comment not allowed: {tok.string!r}"


@pytest.mark.parametrize("path", ALL_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_banned_constructs(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for _, top in top_modules(tree):
        assert top not in BANNED_EVERYWHERE, f"banned import {top}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in BANNED_CALLS, f"banned call {node.func.id}"
        if isinstance(node, ast.keyword) and node.arg == "shell":
            assert not (isinstance(node.value, ast.Constant) and node.value.value is True), "shell=True"
        if isinstance(node, ast.Attribute) and node.attr in {"system", "popen"}:
            assert not (isinstance(node.value, ast.Name) and node.value.id == "os"), "os.system/popen"


@pytest.mark.parametrize("path", SRC_FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_import_layers(path: Path) -> None:
    area = area_of(path)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for full, top in top_modules(tree):
        if top in LAB_ONLY:
            pytest.fail(f"{top} is lab-only")
        if top in THIRD_PARTY_AREAS:
            assert area in THIRD_PARTY_AREAS[top], f"{top} not allowed in {area}"
        if top == "lab":
            assert area in {"commands", "_top"}, "only commands may import lab"
        if top == "flaskproof":
            parts = full.split(".")
            if area in LAYERS and len(parts) > 1 and parts[1] != area:
                assert parts[1] in LAYERS[area], f"{area} may not import {parts[1]}"


@pytest.mark.parametrize("path", py_files(LAB), ids=lambda p: str(p.relative_to(ROOT)))
def test_lab_imports_only_contracts_and_middleware(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for full, top in top_modules(tree):
        if top == "flaskproof":
            assert full.startswith(("flaskproof.contracts", "flaskproof.defense.middleware")), full


def test_scanner_never_reads_ground_truth_manifest() -> None:
    scanner_areas = {
        "core", "crawler", "oracle", "detectors", "scoring", "pipeline", "report", "defense", "accessory",
    }
    for path in SRC_FILES:
        if area_of(path) not in scanner_areas:
            continue
        text = path.read_text(encoding="utf-8")
        assert "ground_truth" not in text.lower(), f"{path.name} references ground truth"
        assert "GroundTruth" not in text, f"{path.name} references GroundTruth contracts"


def test_stdlib_only_in_contracts() -> None:
    for path in py_files(SRC / "contracts"):
        for _full, top in top_modules(ast.parse(path.read_text(encoding="utf-8"))):
            assert top in sys.stdlib_module_names or top == "flaskproof", f"{path.name}: {top}"
