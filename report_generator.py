"""
Penetration Test Report Generator
Generates Technical and Executive reports from engagement session data.
"""

import io
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.shared import Inches, Pt, RGBColor

SEVERITY_COLORS = {
    "critical": RGBColor(0xAA, 0x00, 0x00),
    "high":     RGBColor(0xCC, 0x44, 0x00),
    "medium":   RGBColor(0xDD, 0x99, 0x00),
    "low":      RGBColor(0x22, 0x77, 0xCC),
    "info":     RGBColor(0x44, 0x44, 0x44),
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

RISK_LABELS = {
    "critical": ("CRITICAL RISK", RGBColor(0xAA, 0x00, 0x00)),
    "high":     ("HIGH RISK",     RGBColor(0xCC, 0x44, 0x00)),
    "medium":   ("MEDIUM RISK",   RGBColor(0xDD, 0x99, 0x00)),
    "low":      ("LOW RISK",      RGBColor(0x22, 0x77, 0xCC)),
    "info":     ("INFORMATIONAL", RGBColor(0x44, 0x44, 0x44)),
}


# ── Helpers ────────────────────────────────────────────────────────────────────

def _heading(doc: Document, text: str, level: int = 1) -> None:
    doc.add_heading(text, level=level)


def _para(doc: Document, text: str = "", bold: bool = False, color: RGBColor = None, size: int = 0, align=None) -> None:
    p = doc.add_paragraph()
    if align:
        p.alignment = align
    run = p.add_run(text)
    run.bold = bold
    if color:
        run.font.color.rgb = color
    if size:
        run.font.size = Pt(size)


def _table_row(table, *cells, bold_first: bool = False) -> None:
    row = table.add_row()
    for i, cell in enumerate(cells):
        cell_obj = row.cells[i]
        cell_obj.text = str(cell)
        if bold_first and i == 0:
            for run in cell_obj.paragraphs[0].runs:
                run.bold = True


def _severity_counts(findings: list) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _overall_risk(counts: dict) -> str:
    for sev in SEVERITY_ORDER:
        if counts.get(sev, 0) > 0:
            return sev
    return "info"


def _pie_chart(counts: dict) -> bytes:
    labels, sizes, colors_hex = [], [], []
    color_map = {
        "critical": "#AA0000",
        "high":     "#CC4400",
        "medium":   "#DD9900",
        "low":      "#2277CC",
        "info":     "#888888",
    }
    for sev in SEVERITY_ORDER:
        n = counts.get(sev, 0)
        if n > 0:
            labels.append(f"{sev.capitalize()} ({n})")
            sizes.append(n)
            colors_hex.append(color_map[sev])

    if not sizes:
        sizes, labels, colors_hex = [1], ["No findings"], ["#CCCCCC"]

    fig, ax = plt.subplots(figsize=(5, 3.5))
    ax.pie(sizes, labels=labels, colors=colors_hex, autopct="%1.0f%%", startangle=140)
    ax.set_title("Vulnerability Distribution")
    buf = io.BytesIO()
    plt.tight_layout()
    plt.savefig(buf, format="png", dpi=120)
    plt.close(fig)
    buf.seek(0)
    return buf


def _page_break(doc: Document) -> None:
    doc.add_page_break()


# ── Technical Report ───────────────────────────────────────────────────────────

def generate_technical_report(
    session: dict,
    output_path: str,
    assessor: str = "Penetration Testing Team",
    organization: str = "",
) -> None:
    doc = Document()
    org = organization or session.get("engagement_name", "Client")
    findings = session.get("findings", [])
    hosts = session.get("hosts", {})
    credentials = session.get("credentials", [])
    counts = _severity_counts(findings)
    overall = _overall_risk(counts)
    date_str = datetime.now().strftime("%B %d, %Y")

    # Cover page
    doc.add_paragraph()
    _para(doc, "PENETRATION TEST REPORT", bold=True, size=24, align=WD_ALIGN_PARAGRAPH.CENTER)
    _para(doc, "Technical Assessment", bold=True, size=16, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_paragraph()
    _para(doc, org, bold=True, size=14, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_paragraph()

    info_table = doc.add_table(rows=5, cols=2)
    info_table.style = "Table Grid"
    rows_data = [
        ("Engagement", session.get("engagement_name", "")),
        ("Category", session.get("category", "").upper()),
        ("Assessment Date", date_str),
        ("Assessor", assessor),
        ("Overall Risk", overall.upper()),
    ]
    for i, (label, value) in enumerate(rows_data):
        row = info_table.rows[i]
        row.cells[0].text = label
        row.cells[1].text = value
        for run in row.cells[0].paragraphs[0].runs:
            run.bold = True
        if label == "Overall Risk":
            for run in row.cells[1].paragraphs[0].runs:
                run.bold = True
                run.font.color.rgb = SEVERITY_COLORS.get(overall, SEVERITY_COLORS["info"])

    _page_break(doc)

    # Table of contents placeholder
    _heading(doc, "Table of Contents")
    for section in ["1. Executive Summary", "2. Scope and Methodology", "3. Discovered Hosts",
                    "4. Findings", "5. Captured Credentials", "6. Recommendations", "7. Appendix"]:
        _para(doc, section)
    _page_break(doc)

    # 1. Executive Summary
    _heading(doc, "1. Executive Summary")
    total = sum(counts.values())
    _para(doc, (
        f"A {session.get('category', '')} penetration test was performed against {org} on {date_str}. "
        f"The assessment identified {total} vulnerability/finding(s): "
        f"{counts['critical']} Critical, {counts['high']} High, "
        f"{counts['medium']} Medium, {counts['low']} Low, and {counts['info']} Informational."
    ))
    _para(doc)

    risk_label, risk_color = RISK_LABELS.get(overall, ("UNKNOWN", RGBColor(0, 0, 0)))
    _para(doc, f"Overall Risk Rating: {risk_label}", bold=True, color=risk_color)

    _para(doc)
    chart_buf = _pie_chart(counts)
    doc.add_picture(chart_buf, width=Inches(4.5))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    _page_break(doc)

    # 2. Scope and Methodology
    _heading(doc, "2. Scope and Methodology")
    _heading(doc, "2.1 Scope", level=2)
    scope = session.get("scope", [])
    if scope:
        for target in scope:
            doc.add_paragraph(target, style="List Bullet")
    else:
        _para(doc, "Scope not defined.")

    _heading(doc, "2.2 Methodology", level=2)
    _para(doc, (
        "The assessment followed a structured penetration testing methodology covering: "
        "Reconnaissance, Scanning & Enumeration, Exploitation, Post-Exploitation, and Reporting. "
        "Testing was conducted in accordance with industry standards (PTES, OWASP, NIST SP 800-115)."
    ))
    _para(doc)
    phase = session.get("phase", "")
    _para(doc, f"Final phase reached: {phase.replace('_', ' ').title()}")
    _page_break(doc)

    # 3. Discovered Hosts
    _heading(doc, "3. Discovered Hosts")
    if hosts:
        table = doc.add_table(rows=1, cols=4)
        table.style = "Table Grid"
        hdr = table.rows[0].cells
        hdr[0].text, hdr[1].text, hdr[2].text, hdr[3].text = "IP Address", "Hostname", "Open Ports", "Services"
        for cell in hdr:
            for run in cell.paragraphs[0].runs:
                run.bold = True

        for ip, info in hosts.items():
            open_ports = info.get("open_ports", [])
            services = info.get("services", {})
            svc_str = ", ".join(
                f"{p}/{v['service']}" for p, v in sorted(services.items(), key=lambda x: int(x[0]))
            )[:80]
            row = table.add_row().cells
            row[0].text = ip
            row[1].text = info.get("hostname", "")
            row[2].text = ", ".join(str(p) for p in open_ports[:20])
            row[3].text = svc_str
    else:
        _para(doc, "No hosts recorded in session.")
    _page_break(doc)

    # 4. Findings
    _heading(doc, "4. Findings")
    _para(doc, f"Total findings: {sum(counts.values())}")
    _para(doc)

    findings_by_sev = {s: [] for s in SEVERITY_ORDER}
    for f in findings:
        findings_by_sev[f.get("severity", "info")].append(f)

    finding_num = 1
    for sev in SEVERITY_ORDER:
        sev_findings = findings_by_sev[sev]
        if not sev_findings:
            continue
        _heading(doc, f"4.{SEVERITY_ORDER.index(sev)+1} {sev.capitalize()} Findings ({len(sev_findings)})", level=2)

        for f in sev_findings:
            _heading(doc, f"{finding_num}. {f.get('title', 'Untitled')}", level=3)

            details = doc.add_table(rows=0, cols=2)
            details.style = "Table Grid"
            for label, value in [
                ("Severity", sev.upper()),
                ("Affected Host", f.get("host", "N/A")),
                ("Port", str(f.get("port", "")) or "N/A"),
                ("Detected by", f.get("tool", "manual")),
                ("Date", f.get("timestamp", "")[:10]),
            ]:
                row = details.add_row().cells
                row[0].text = label
                row[1].text = value
                for run in row[0].paragraphs[0].runs:
                    run.bold = True
                if label == "Severity":
                    for run in row[1].paragraphs[0].runs:
                        run.bold = True
                        run.font.color.rgb = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["info"])

            _para(doc)
            _para(doc, "Description", bold=True)
            _para(doc, f.get("description", ""))

            if f.get("recommendation"):
                _para(doc)
                _para(doc, "Recommendation", bold=True)
                _para(doc, f["recommendation"])

            _para(doc)
            finding_num += 1

    _page_break(doc)

    # 5. Captured Credentials
    _heading(doc, "5. Captured Credentials")
    if credentials:
        table = doc.add_table(rows=1, cols=5)
        table.style = "Table Grid"
        hdr = table.rows[0].cells
        for i, h in enumerate(["Host", "Service", "Username", "Password/Hash", "Notes"]):
            hdr[i].text = h
            for run in hdr[i].paragraphs[0].runs:
                run.bold = True
        for c in credentials:
            secret = c.get("password") or (f"HASH: {c.get('hash', '')[:30]}..." if c.get("hash") else "")
            row = table.add_row().cells
            row[0].text = c.get("host", "")
            row[1].text = c.get("service", "")
            row[2].text = c.get("username", "")
            row[3].text = secret
            row[4].text = c.get("notes", "")
    else:
        _para(doc, "No credentials captured during this engagement.")
    _page_break(doc)

    # 6. Recommendations
    _heading(doc, "6. Recommendations")
    recs = [f for f in findings if f.get("recommendation")]
    if recs:
        recs_sorted = sorted(recs, key=lambda x: SEVERITY_ORDER.index(x.get("severity", "info")))
        table = doc.add_table(rows=1, cols=4)
        table.style = "Table Grid"
        hdr = table.rows[0].cells
        for i, h in enumerate(["Priority", "Finding", "Recommendation", "Host"]):
            hdr[i].text = h
            for run in hdr[i].paragraphs[0].runs:
                run.bold = True
        for f in recs_sorted:
            row = table.add_row().cells
            row[0].text = f.get("severity", "info").upper()
            row[1].text = f.get("title", "")
            row[2].text = f.get("recommendation", "")
            row[3].text = f.get("host", "")
            for run in row[0].paragraphs[0].runs:
                run.bold = True
                run.font.color.rgb = SEVERITY_COLORS.get(f.get("severity", "info"), SEVERITY_COLORS["info"])
    else:
        _para(doc, "No recommendations recorded. Add recommendations to findings for structured output.")
    _page_break(doc)

    # 7. Appendix — Tool Log
    _heading(doc, "7. Appendix — Tool Execution Log")
    tool_log = session.get("tool_log", [])
    if tool_log:
        for entry in tool_log[-30:]:
            _para(doc, f"[{entry.get('timestamp', '')[:19]}] {entry.get('tool', '')}  {entry.get('args', '')}", bold=True)
            output = entry.get("output", "")[:500]
            _para(doc, output)
            _para(doc)
    else:
        _para(doc, "No tool log entries.")

    doc.save(output_path)


# ── Executive Report ───────────────────────────────────────────────────────────

def generate_executive_report(
    session: dict,
    output_path: str,
    assessor: str = "Penetration Testing Team",
    organization: str = "",
) -> None:
    doc = Document()
    org = organization or session.get("engagement_name", "Client")
    findings = session.get("findings", [])
    counts = _severity_counts(findings)
    overall = _overall_risk(counts)
    date_str = datetime.now().strftime("%B %d, %Y")
    risk_label, risk_color = RISK_LABELS.get(overall, ("UNKNOWN", RGBColor(0, 0, 0)))

    # Cover
    doc.add_paragraph()
    _para(doc, "PENETRATION TEST", bold=True, size=22, align=WD_ALIGN_PARAGRAPH.CENTER)
    _para(doc, "Executive Summary", bold=True, size=18, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_paragraph()
    _para(doc, org, bold=True, size=14, align=WD_ALIGN_PARAGRAPH.CENTER)
    _para(doc, date_str, size=11, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_paragraph()
    _para(doc, f"Prepared by: {assessor}", align=WD_ALIGN_PARAGRAPH.CENTER)
    _page_break(doc)

    # Overall Risk
    _heading(doc, "Overall Risk Rating")
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(risk_label)
    run.bold = True
    run.font.size = Pt(32)
    run.font.color.rgb = risk_color

    doc.add_paragraph()
    chart_buf = _pie_chart(counts)
    doc.add_picture(chart_buf, width=Inches(4.5))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER

    # Summary stats
    doc.add_paragraph()
    stats_table = doc.add_table(rows=1, cols=5)
    stats_table.style = "Table Grid"
    hdr = stats_table.rows[0].cells
    for i, sev in enumerate(["Critical", "High", "Medium", "Low", "Info"]):
        hdr[i].text = sev
        for run in hdr[i].paragraphs[0].runs:
            run.bold = True
            run.font.color.rgb = SEVERITY_COLORS.get(sev.lower(), SEVERITY_COLORS["info"])
    row = stats_table.add_row().cells
    for i, sev in enumerate(SEVERITY_ORDER):
        row[i].text = str(counts.get(sev, 0))
        for run in row[i].paragraphs[0].runs:
            run.bold = True

    _page_break(doc)

    # Scope
    _heading(doc, "Assessment Scope")
    scope = session.get("scope", [])
    if scope:
        for t in scope:
            doc.add_paragraph(t, style="List Bullet")
    _para(doc, f"\nCategory assessed: {session.get('category', '').upper()}", bold=True)

    _page_break(doc)

    # Business Impact
    _heading(doc, "Business Impact")
    impact_text = {
        "critical": (
            "Critical vulnerabilities were identified that represent an immediate threat to business operations. "
            "These could allow unauthorized access to sensitive systems, data exfiltration, service disruption, "
            "or complete compromise of the environment. Immediate remediation is required."
        ),
        "high": (
            "High-severity vulnerabilities were found that pose significant risk to the organization. "
            "These could enable attackers to gain unauthorized access or escalate privileges. "
            "Remediation should be prioritized within the current sprint/cycle."
        ),
        "medium": (
            "Medium-severity vulnerabilities were identified that could be exploited under certain conditions. "
            "While not immediately critical, these should be addressed in the near term to reduce overall risk exposure."
        ),
        "low": (
            "Low-severity vulnerabilities were noted. These present limited risk individually but "
            "may contribute to a larger attack chain. Remediation should be planned as part of regular security hygiene."
        ),
        "info": (
            "Only informational findings were identified. No significant vulnerabilities were discovered "
            "during this assessment. Maintain current security posture and continue regular assessments."
        ),
    }
    _para(doc, impact_text.get(overall, ""))

    _page_break(doc)

    # Priority Recommendations
    _heading(doc, "Priority Recommendations")
    recs = [f for f in findings if f.get("recommendation")]
    recs_sorted = sorted(recs, key=lambda x: SEVERITY_ORDER.index(x.get("severity", "info")))[:10]

    if recs_sorted:
        for i, f in enumerate(recs_sorted, 1):
            sev = f.get("severity", "info")
            p = doc.add_paragraph()
            run = p.add_run(f"{i}. [{sev.upper()}] {f.get('title', '')}")
            run.bold = True
            run.font.color.rgb = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["info"])
            _para(doc, f.get("recommendation", ""))
            doc.add_paragraph()
    else:
        _para(doc, "No specific recommendations were captured. Refer to the Technical Report for details.")

    _page_break(doc)

    # Conclusion
    _heading(doc, "Conclusion")
    _para(doc, (
        f"This penetration test of {org} was conducted on {date_str} by {assessor}. "
        f"The assessment covered {session.get('category', 'the target')} environment "
        f"and identified {sum(counts.values())} total finding(s). "
        f"The overall risk is rated {risk_label}. "
        f"The organization is advised to remediate critical and high findings as a priority, "
        f"followed by medium-severity issues in the next security cycle."
    ))

    doc.save(output_path)


# ── PDF Conversion ─────────────────────────────────────────────────────────────

def convert_to_pdf(docx_path: str) -> str:
    pdf_path = docx_path.replace(".docx", ".pdf")
    try:
        # On Linux/Kali: use LibreOffice
        import subprocess
        import os
        out_dir = str(Path(docx_path).parent)
        result = subprocess.run(
            ["libreoffice", "--headless", "--convert-to", "pdf", "--outdir", out_dir, docx_path],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode == 0:
            return pdf_path
        # Fallback: docx2pdf (Windows/Mac)
        from docx2pdf import convert
        convert(docx_path, pdf_path)
        return pdf_path
    except Exception as exc:
        raise RuntimeError(f"PDF conversion failed: {exc}. Ensure LibreOffice is installed: sudo apt install libreoffice")
