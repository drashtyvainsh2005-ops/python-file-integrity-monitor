"""
Integrity report generation (on-screen data + PDF export).
"""
import os
from fpdf import FPDF
from db import get_db, now_display


def build_report_data():
    conn = get_db()
    baseline = conn.execute(
        "SELECT * FROM baseline ORDER BY id DESC LIMIT 1"
    ).fetchone()
    latest_scan = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
    ).fetchone()
    monitored = conn.execute(
        "SELECT * FROM monitored_folder ORDER BY id DESC LIMIT 1"
    ).fetchone()
    active_alerts = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE status = 'Active'"
    ).fetchone()["c"]
    resolved_alerts = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE status = 'Resolved'"
    ).fetchone()["c"]
    conn.close()

    return {
        "folder": monitored["folder_path"] if monitored else "Not set",
        "baseline_created": baseline["created_at"] if baseline else "No baseline",
        "last_scan": latest_scan["timestamp"] if latest_scan else "No scan yet",
        "total_files": latest_scan["total_files"] if latest_scan else 0,
        "unchanged": latest_scan["unchanged"] if latest_scan else 0,
        "modified": latest_scan["modified"] if latest_scan else 0,
        "added": latest_scan["added"] if latest_scan else 0,
        "deleted": latest_scan["deleted"] if latest_scan else 0,
        "active_alerts": active_alerts,
        "resolved_alerts": resolved_alerts,
        "result": latest_scan["result"] if latest_scan else "NO SCAN YET",
        "generated": now_display(),
    }


def generate_pdf(output_path):
    data = build_report_data()

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "FILE INTEGRITY REPORT", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 6, f"Generated: {data['generated']}", ln=True)
    pdf.set_text_color(0, 0, 0)
    pdf.ln(6)

    def row(label, value):
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(55, 8, label, border=0, new_x="RIGHT", new_y="TOP")
        pdf.set_font("Helvetica", "", 11)
        pdf.cell(0, 8, str(value), border=0, new_x="LMARGIN", new_y="NEXT")

    pdf.set_draw_color(200, 200, 200)
    row("Monitored Folder:", data["folder"])
    row("Baseline Created:", data["baseline_created"])
    row("Last Scan:", data["last_scan"])
    pdf.ln(4)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    row("Total Files:", data["total_files"])
    row("Unchanged:", data["unchanged"])
    row("Modified:", data["modified"])
    row("Added:", data["added"])
    row("Deleted:", data["deleted"])
    pdf.ln(4)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    row("Active Alerts:", data["active_alerts"])
    row("Resolved Alerts:", data["resolved_alerts"])
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 13)
    result_color = (200, 60, 60) if "CHANGES" in data["result"] else (40, 150, 90)
    pdf.set_text_color(*result_color)
    pdf.cell(0, 10, f"Overall Result: {data['result']}", ln=True)
    pdf.set_text_color(0, 0, 0)

    pdf.set_font("Helvetica", "I", 8)
    pdf.ln(10)
    pdf.multi_cell(
        0,
        5,
        "Note: A detected file modification does not automatically indicate malware "
        "or an attack. It only means the file differs from the trusted baseline. "
        "The user should investigate the reason for each change.",
    )

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    pdf.output(output_path)
    return output_path
