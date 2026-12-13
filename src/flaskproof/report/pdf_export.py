from __future__ import annotations

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.platypus import Flowable, SimpleDocTemplate

from flaskproof.contracts.report import ScanReport
from flaskproof.report.pdf_sections import (
    build_cover_section,
    build_coverage_section,
    build_findings_section,
    build_retest_and_scope_sections,
    build_styles,
    build_summary_section,
)


def write_report_pdf(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    styles = build_styles()
    story: list[Flowable] = []
    story.extend(build_cover_section(report, styles))
    story.extend(build_summary_section(report, styles))
    story.extend(build_coverage_section(report, styles))
    story.extend(build_findings_section(report, styles))
    story.extend(build_retest_and_scope_sections(report, styles))
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        invariant=1,
        title="FlaskProof security report",
        author="FlaskProof",
    )
    doc.build(story)
