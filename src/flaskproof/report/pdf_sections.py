from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, StyleSheet1, getSampleStyleSheet
from reportlab.platypus import Flowable, Paragraph, Preformatted, Spacer, Table, TableStyle

from flaskproof.contracts.enums import Confidence, ScanStatus, Severity
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.report import RemediationSnippet, ScanReport
from flaskproof.report.sanitize import clean_text, escape_markup, wrap_lines

ETHICS_STATEMENT = (
    "Authorized local lab use only. Synthetic data. No third-party systems were contacted."
)

_CONFIRMED = frozenset({Confidence.CONFIRMED_BEHAVIOR, Confidence.CONFIRMED_UNSAFE_CONTEXT})


@dataclass(frozen=True, slots=True)
class PdfStyles:
    title: ParagraphStyle
    heading: ParagraphStyle
    subheading: ParagraphStyle
    body: ParagraphStyle
    bold: ParagraphStyle
    code: ParagraphStyle


def build_styles() -> PdfStyles:
    sheet: StyleSheet1 = getSampleStyleSheet()
    return PdfStyles(
        title=ParagraphStyle("FPTitle", parent=sheet["Title"], fontName="Helvetica-Bold", fontSize=18),
        heading=ParagraphStyle("FPHeading", parent=sheet["Heading1"], fontName="Helvetica-Bold", fontSize=13, spaceBefore=10, spaceAfter=4),
        subheading=ParagraphStyle("FPSub", parent=sheet["Heading2"], fontName="Helvetica-Bold", fontSize=11, spaceBefore=6, spaceAfter=2),
        body=ParagraphStyle("FPBody", parent=sheet["BodyText"], fontName="Helvetica", fontSize=9, leading=12),
        bold=ParagraphStyle("FPBold", parent=sheet["BodyText"], fontName="Helvetica-Bold", fontSize=9, leading=12),
        code=ParagraphStyle("FPCode", parent=sheet["Code"], fontName="Courier", fontSize=7.5, leading=9.5),
    )


def _p(text: str, style: ParagraphStyle, limit: int = 500) -> Paragraph:
    return Paragraph(escape_markup(clean_text(text, limit)), style)


def _pre(text: str, style: ParagraphStyle, limit: int = 1200) -> Preformatted:
    cleaned = clean_text(text, limit)
    return Preformatted(wrap_lines(cleaned, 90), style)


def _table_style() -> TableStyle:
    return TableStyle(
        [
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
    )


def build_cover_section(report: ScanReport, styles: PdfStyles) -> list[Flowable]:
    flows: list[Flowable] = [
        _p("FlaskProof Security Report", styles.title, 120),
        Spacer(1, 6),
        _p(f"Target: {report.target.base_url}", styles.body, 300),
        _p(f"Scan ID: {report.scan_id} | Status: {report.status.value}", styles.body, 200),
        _p(f"Started: {report.started_at} | Finished: {report.finished_at}", styles.body, 200),
        _p(
            f"Limits: depth={report.limits.max_depth}, urls={report.limits.max_urls}, "
            f"requests={report.limits.max_requests}, rps={report.limits.requests_per_second}",
            styles.body,
            200,
        ),
        _p(f"Tool: {report.tool.name} {report.tool.version} (schema {report.tool.schema_version})", styles.body, 200),
        Spacer(1, 6),
        _p(ETHICS_STATEMENT, styles.bold, 300),
        Spacer(1, 4),
        _p("Disclaimers", styles.subheading, 120),
    ]
    for item in report.disclaimers:
        flows.append(_p(f"- {item}", styles.body, 400))
    return flows


def build_summary_section(report: ScanReport, styles: PdfStyles) -> list[Flowable]:
    flows: list[Flowable] = [_p("Executive Summary", styles.heading, 120)]
    if report.status == ScanStatus.COMPLETED_WITH_LIMITS:
        flows.append(_p("Note: Scan completed with safety limits reached.", styles.bold, 200))
    tier_counts = Counter(f.confidence.value for f in report.findings)
    sev_counts = Counter(
        f.cvss.severity.value for f in report.findings if f.confidence in _CONFIRMED and f.cvss is not None
    )
    flows.append(
        _p(
            f"Confirmed behavior: {tier_counts.get(Confidence.CONFIRMED_BEHAVIOR.value, 0)} | "
            f"Confirmed unsafe context: {tier_counts.get(Confidence.CONFIRMED_UNSAFE_CONTEXT.value, 0)} | "
            f"Policy observations: {tier_counts.get(Confidence.POLICY_OBSERVATION.value, 0)}",
            styles.body,
            300,
        )
    )
    flows.append(
        _p(
            f"Severity (confirmed): Critical={sev_counts.get(Severity.CRITICAL.value, 0)}, "
            f"High={sev_counts.get(Severity.HIGH.value, 0)}, "
            f"Medium={sev_counts.get(Severity.MEDIUM.value, 0)}, "
            f"Low={sev_counts.get(Severity.LOW.value, 0)}",
            styles.body,
            300,
        )
    )
    flows.append(
        _p(
            f"Probable: {tier_counts.get(Confidence.PROBABLE.value, 0)} | "
            f"Inconclusive: {tier_counts.get(Confidence.INCONCLUSIVE.value, 0)} (counts only)",
            styles.body,
            200,
        )
    )
    return flows


def build_coverage_section(report: ScanReport, styles: PdfStyles) -> list[Flowable]:
    flows: list[Flowable] = [_p("OWASP Top 10:2025 Coverage Matrix", styles.heading, 120)]
    rows: list[list[Flowable]] = [[_p("OWASP", styles.bold), _p("Level", styles.bold), _p("Detected / Guided / Out", styles.bold), _p("Reason", styles.bold)]]
    for row in report.coverage:
        detail = f"D: {', '.join(row.detected) or '-'} | G: {', '.join(row.guided) or '-'} | O: {', '.join(row.out) or '-'}"
        rows.append([
            _p(f"{row.owasp.value} {row.name}", styles.body, 120),
            _p(row.level.value, styles.body, 40),
            _p(detail, styles.body, 300),
            _p(row.reason, styles.body, 300),
        ])
    table = Table(rows, colWidths=[110, 60, 170, 170], repeatRows=1)
    table.setStyle(_table_style())
    flows.append(table)
    return flows


def build_findings_section(report: ScanReport, styles: PdfStyles) -> list[Flowable]:
    remedies = {r.remediation_id: r for r in report.remediations}
    retests = {r.finding_fingerprint: r for r in report.retests}
    confirmed = [f for f in report.findings if f.confidence in _CONFIRMED]
    policy = [f for f in report.findings if f.confidence == Confidence.POLICY_OBSERVATION]
    flows: list[Flowable] = [_p("Confirmed Findings", styles.heading, 120)]
    if not confirmed:
        flows.append(_p("No confirmed findings.", styles.body, 120))
    for f in confirmed:
        flows.extend(_render_finding(f, remedies.get(f.remediation_id), retests.get(f.fingerprint), styles))
    flows.append(_p("Policy Observations", styles.heading, 120))
    if not policy:
        flows.append(_p("No policy observations.", styles.body, 120))
    for f in policy:
        flows.extend(_render_finding(f, remedies.get(f.remediation_id), retests.get(f.fingerprint), styles))
    return flows


def _render_finding(
    finding: Finding,
    remedy: RemediationSnippet | None,
    retest_status: object | None,
    styles: PdfStyles,
) -> list[Flowable]:
    flows: list[Flowable] = [
        _p(f"{finding.title} [{finding.finding_class.value}]", styles.subheading, 160),
        _p(
            f"{finding.cwe} | {finding.owasp} | {finding.method} {finding.path} param={finding.param or '-'} | "
            f"Confidence: {finding.confidence.value}",
            styles.body,
            300,
        ),
    ]
    if finding.cvss is not None:
        flows.append(
            _p(
                f"CVSS 3.1: {finding.cvss.base} ({finding.cvss.severity.value}) {finding.cvss.vector} — {finding.cvss.assumptions}",
                styles.body,
                400,
            )
        )
    elif finding.policy_rating is not None:
        flows.append(_p(f"Policy rating: {finding.policy_rating.value} (no CVSS)", styles.body, 120))
    if retest_status is not None and hasattr(retest_status, "status"):
        flows.append(_p(f"Mitigation status: {retest_status.status.value}", styles.bold, 120))
    if finding.evidence.redacted_excerpt:
        flows.append(_pre(finding.evidence.redacted_excerpt, styles.code, 300))
    if remedy is not None:
        flows.append(_p(f"Remediation ({remedy.remediation_id}): {remedy.explanation}", styles.body, 500))
        flows.append(_pre(f"Before:\n{remedy.vulnerable_snippet}\n\nAfter:\n{remedy.fixed_snippet}", styles.code, 1200))
    flows.append(Spacer(1, 6))
    return flows


def build_retest_and_scope_sections(report: ScanReport, styles: PdfStyles) -> list[Flowable]:
    flows: list[Flowable] = [_p("Virtual-Patch Retest Results", styles.heading, 120)]
    if not report.retests:
        flows.append(_p("No virtual-patch retests recorded.", styles.body, 120))
    else:
        for r in report.retests:
            flows.append(_p(r.limitation, styles.bold, 300))
            flows.append(
                _p(
                    f"Patch {r.virtual_patch_id or '-'} ({r.finding_fingerprint[:12]}): {r.status.value} | "
                    f"Attacks blocked: {r.attack_blocked}/{r.attack_total} | Benign passed: {r.benign_passed}/{r.benign_total}",
                    styles.body,
                    300,
                )
            )
    flows.append(_p("Scope Log Summary", styles.heading, 120))
    denial_counts = Counter(d.code.value for d in report.scope_denials)
    summary = ", ".join(f"{k}={v}" for k, v in sorted(denial_counts.items())) or "none"
    flows.append(_p(f"Total denials: {report.stats.scope_denials} ({summary})", styles.body, 300))
    for d in report.scope_denials[:10]:
        flows.append(_p(f"- {d.method.value} {d.url} [{d.code.value}]", styles.body, 300))
    if report.accessory is not None:
        flows.append(_p("Accessory Output", styles.heading, 120))
        flows.append(_p(report.accessory.label, styles.bold, 200))
        for af in report.accessory.findings[:20]:
            flows.append(_p(f"- [{af.tool}] {af.rule_id} {af.path}:{af.line} {af.message}", styles.body, 300))
    return flows
