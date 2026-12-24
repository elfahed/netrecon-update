"""
NetRecon - Word report generation using python-docx.
"""
from docx import Document
from docx.shared import Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
import datetime

SEVERITY_COLORS = {
    "Critical": RGBColor(0x8B, 0x00, 0x00),
    "High": RGBColor(0xC0, 0x39, 0x2B),
    "Medium": RGBColor(0xD4, 0x8A, 0x06),
    "Low": RGBColor(0x1F, 0x6F, 0xB2),
    "Review": RGBColor(0x55, 0x55, 0x55),
    "Info": RGBColor(0x55, 0x55, 0x55),
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Review", "Info"]


def generate_report(target, port_findings, web_findings, output_path):
    doc = Document()

    title = doc.add_heading("Network & Web Vulnerability Report", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    meta = doc.add_paragraph()
    meta.add_run(f"Target: {target}\n").bold = True
    meta.add_run(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
    meta.add_run("Tool: NetRecon")

    all_findings = port_findings + web_findings
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in all_findings:
        counts[f.get("severity", "Info")] = counts.get(f.get("severity", "Info"), 0) + 1

    doc.add_heading("Summary", level=1)
    summary_table = doc.add_table(rows=1, cols=len(SEVERITY_ORDER))
    summary_table.style = "Light Grid Accent 1"
    hdr = summary_table.rows[0].cells
    for i, sev in enumerate(SEVERITY_ORDER):
        hdr[i].text = f"{sev}\n{counts.get(sev, 0)}"

    doc.add_heading("Network / Port Findings", level=1)
    if not port_findings:
        doc.add_paragraph("No open ports detected or scan not run.")
    else:
        _write_findings(doc, port_findings)

    doc.add_heading("Web Application Findings", level=1)
    if not web_findings:
        doc.add_paragraph("No web checks run for this target.")
    else:
        _write_findings(doc, web_findings)

    doc.add_heading("Disclaimer", level=1)
    doc.add_paragraph(
        "This report was generated automatically by NetRecon. Findings are based on "
        "banner/version detection and publicly documented nmap NSE scripts; they are "
        "indicators, not confirmed exploits, and should be manually verified. Only run "
        "this tool against systems you own or are explicitly authorized to test."
    )

    doc.save(output_path)
    return output_path


def _write_findings(doc, findings):
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.get("severity", "Info")))
    for f in ordered:
        p = doc.add_paragraph()
        run = p.add_run(f"[{f.get('severity', 'Info')}] {f['title']}")
        run.bold = True
        run.font.color.rgb = SEVERITY_COLORS.get(f.get("severity", "Info"), RGBColor(0, 0, 0))
        run.font.size = Pt(12)

        if f.get("detail"):
            d = doc.add_paragraph(f"Detail: {f['detail']}")
            d.paragraph_format.left_indent = Pt(12)
        if f.get("recommendation"):
            r = doc.add_paragraph(f"Recommendation: {f['recommendation']}")
            r.paragraph_format.left_indent = Pt(12)
        doc.add_paragraph()
