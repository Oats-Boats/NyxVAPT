from __future__ import annotations
import csv
import html
import io
import json
import textwrap
from typing import Any


def to_json_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    return json.dumps({"scan": scan, "findings": findings}, indent=2)


def to_csv_report(findings: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "severity", "status", "title", "owasp_category", "cwe_id", "url", "parameter", "remediation"])
    for f in findings:
        writer.writerow([
            f.get("id"), f.get("severity"), f.get("status"), f.get("title"),
            f.get("owasp_category"), f.get("cwe_id"), f.get("url"), f.get("parameter") or "", f.get("remediation"),
        ])
    return buf.getvalue()


def to_sarif_report(scan_name: str, findings: list[dict[str, Any]]) -> str:
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    results = [
        {
            "ruleId": f.get("check_id", "nyx-check"),
            "level": level_map.get(f.get("severity", "Medium"), "warning"),
            "message": {"text": f"{f.get('title')}: {f.get('description')}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.get("url", "")}}}],
        }
        for f in findings if f.get("status") != "False Positive"
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "NyxVAPT", "version": "1.0.0", "informationUri": "https://localhost"}}, "results": results, "properties": {"scanName": scan_name}}],
    }
    return json.dumps(sarif, indent=2)


def to_html_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    rows = []
    for f in findings:
        rows.append(
            f"<tr><td>{html.escape(str(f.get('severity')))}</td>"
            f"<td>{html.escape(str(f.get('status')))}</td>"
            f"<td>{html.escape(str(f.get('title')))}</td>"
            f"<td>{html.escape(str(f.get('owasp_category')))}</td>"
            f"<td>{html.escape(str(f.get('url')))}</td>"
            f"<td>{html.escape(str(f.get('remediation')))}</td></tr>"
        )
    summary = scan.get("ollama_summary") or {}
    exec_txt = html.escape(str(summary.get("executive_summary", "Web VAPT Technical Report")))
    impact_txt = html.escape(str(summary.get("business_impact", "")))
    narrative_items = "".join(
        f"<li>{html.escape(str(item))}</li>" for item in (summary.get("prioritized_narrative") or [])
    )
    remediation_items = "".join(
        f"<li>{html.escape(str(item))}</li>" for item in (summary.get("remediation_guidance") or [])
    )
    ai_block = f"<h2>Executive Summary</h2><p>{exec_txt}</p>"
    if impact_txt:
        ai_block += f"<h3>Business Impact</h3><p>{impact_txt}</p>"
    if narrative_items:
        ai_block += f"<h3>Prioritized Narrative</h3><ul>{narrative_items}</ul>"
    if remediation_items:
        ai_block += f"<h3>Remediation Guidance</h3><ul>{remediation_items}</ul>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NyxVAPT Report - {html.escape(str(scan.get('name')))}</title>
<style>body{{font-family:Segoe UI,sans-serif;margin:24px;background:#f5f7fa;color:#111}}table{{width:100%;border-collapse:collapse;background:#fff;margin-top:16px}}th,td{{border:1px solid #ddd;padding:8px;text-align:left;font-size:13px}}th{{background:#1f2937;color:#fff}}</style>
</head><body><h1>NyxVAPT Report: {html.escape(str(scan.get('name')))}</h1>{ai_block}
<h2>Findings ({len(findings)})</h2>
<table><thead><tr><th>Severity</th><th>Status</th><th>Finding</th><th>OWASP</th><th>URL</th><th>Remediation</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></body></html>"""


def _pdf_escape(text: str) -> str:
    safe = text.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def to_pdf_report(scan: dict[str, Any], findings: list[dict[str, Any]]) -> bytes:
    """Zero-dependency pure-Python PDF 1.4 generator for NyxVAPT reports."""
    page_w, page_h = 595, 842  # A4
    margin_x = 42
    top_y = 795
    bottom_y = 48

    lines: list[tuple[str, str, int, int]] = []

    def add_wrapped(text: str, font: str = "F1", size: int = 10, leading: int = 14, width: int = 90, prefix: str = "") -> None:
        cleaned = str(text or "").replace("\r", " ").replace("\n", " ").strip()
        if not cleaned:
            return
        wrapped = textwrap.wrap(cleaned, width=width) or [""]
        for idx, part in enumerate(wrapped):
            p = prefix if idx == 0 else (" " * len(prefix))
            lines.append((f"{p}{part}", font, size, leading))

    def add_spacer(px: int = 8) -> None:
        lines.append(("", "F1", 8, px))

    scan_name = str(scan.get("name") or "Target Assessment")
    targets = ", ".join(str(t) for t in (scan.get("targets") or []))
    status = str(scan.get("status") or "")
    created = str(scan.get("created_at") or "")[:19].replace("T", " ")

    lines.append(("NyxVAPT Security Assessment Report", "F2", 16, 22))
    lines.append((f"Scan: {scan_name}", "F2", 12, 17))
    add_wrapped(f"Targets: {targets}", "F1", 9, 13, width=96)
    lines.append((f"Status: {status}   |   Created: {created} UTC   |   Total Findings: {len(findings)}", "F1", 9, 14))
    lines.append(("-" * 92, "F1", 9, 14))
    add_spacer(6)

    summary = scan.get("ollama_summary") or {}
    if summary:
        src = summary.get("source", "ai")
        lines.append((f"EXECUTIVE SUMMARY ({src})", "F2", 11, 16))
        add_wrapped(summary.get("executive_summary", ""), "F1", 10, 14, width=90)
        add_spacer(6)

        if summary.get("business_impact"):
            lines.append(("BUSINESS IMPACT", "F2", 11, 16))
            add_wrapped(summary.get("business_impact", ""), "F1", 10, 14, width=90)
            add_spacer(6)

        narrative = summary.get("prioritized_narrative") or []
        if narrative:
            lines.append(("PRIORITIZED NARRATIVE", "F2", 11, 16))
            for item in narrative:
                add_wrapped(str(item), "F1", 9, 13, width=92, prefix="- ")
            add_spacer(6)

        guidance = summary.get("remediation_guidance") or []
        if guidance:
            lines.append(("REMEDIATION GUIDANCE", "F2", 11, 16))
            for item in guidance:
                add_wrapped(str(item), "F1", 9, 13, width=92, prefix="- ")
            add_spacer(8)

    lines.append((f"FINDINGS DETAIL ({len(findings)})", "F2", 12, 18))
    lines.append(("-" * 92, "F1", 9, 13))

    if not findings:
        lines.append(("No findings recorded for this scan.", "F1", 10, 14))
    else:
        for idx, f in enumerate(findings, 1):
            sev = str(f.get("severity") or "Info")
            st = str(f.get("status") or "Open")
            title = str(f.get("title") or "Untitled Finding")
            owasp = str(f.get("owasp_category") or "")
            cwe = str(f.get("cwe_id") or "")
            url = str(f.get("url") or "")
            desc = str(f.get("description") or "")
            rem = str(f.get("remediation") or "")
            risk = f.get("risk_score", 0)

            add_wrapped(f"{idx}. [{sev}] {title} ({st} | Risk: {risk})", "F2", 10, 14, width=88)
            add_wrapped(f"URL: {url}", "F1", 9, 12, width=95)
            add_wrapped(f"Classification: {owasp} | {cwe}", "F1", 9, 12, width=95)
            add_wrapped(f"Description: {desc}", "F1", 9, 12, width=95)
            add_wrapped(f"Remediation: {rem}", "F1", 9, 12, width=95)
            if f.get("screenshot_path"):
                add_wrapped(f"Screenshot: {f.get('screenshot_path')}", "F1", 8, 11, width=98)
            add_spacer(8)

    pages: list[str] = []
    cur_cmds: list[str] = []
    y = top_y

    for text, font, size, leading in lines:
        if y - leading < bottom_y:
            pages.append("\n".join(cur_cmds))
            cur_cmds = []
            y = top_y
        if text:
            cur_cmds.append(f"BT /{font} {size} Tf {margin_x} {y} Td ({_pdf_escape(text)}) Tj ET")
        y -= leading

    if cur_cmds or not pages:
        pages.append("\n".join(cur_cmds))

    objects: list[bytes] = []
    page_obj_ids: list[int] = []

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    next_id = 5
    for idx, stream_str in enumerate(pages, 1):
        footer = f"\nBT /F1 8 Tf {margin_x} 24 Td (NyxVAPT Report - Page {idx} of {len(pages)}) Tj ET"
        stream_bytes = (stream_str + footer).encode("latin-1", "replace")
        content_id = next_id
        page_id = next_id + 1
        next_id += 2

        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        page_obj_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>".encode("ascii")

    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(objects, 1):
        offsets.append(out.tell())
        out.write(f"{obj_num} 0 obj\n".encode("ascii"))
        out.write(body)
        out.write(b"\nendobj\n")

    xref_pos = out.tell()
    out.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.write(f"{off:010d} 00000 n \n".encode("ascii"))
    out.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return out.getvalue()
