import os
import secrets
from functools import wraps
from datetime import datetime, timedelta

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, send_file
)
from werkzeug.security import generate_password_hash, check_password_hash

from db import get_db, init_db, now_iso, now_display
import scanner
import reports

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin123"  # change this after first login (see Settings)


# ---------------------------------------------------------------------------
# Setup helpers
# ---------------------------------------------------------------------------

def ensure_default_user():
    conn = get_db()
    existing = conn.execute("SELECT id FROM users LIMIT 1").fetchone()
    if not existing:
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (DEFAULT_USERNAME, generate_password_hash(DEFAULT_PASSWORD), now_iso()),
        )
        conn.commit()
    conn.close()


def get_setting(key, default=None):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_setting(key, value):
    conn = get_db()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )
    conn.commit()
    conn.close()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        timeout_min = int(get_setting("session_timeout_minutes", 30))
        last_active = session.get("last_active")
        if last_active:
            last_active_dt = datetime.strptime(last_active, "%Y-%m-%dT%H:%M:%S")
            if datetime.now() - last_active_dt > timedelta(minutes=timeout_min):
                session.clear()
                flash("Session timed out. Please log in again.", "warning")
                return redirect(url_for("login"))
        session["last_active"] = now_iso()
        return f(*args, **kwargs)
    return wrapper


def get_monitored_folder():
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM monitored_folder ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    return row


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["last_active"] = now_iso()
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.route("/")
@login_required
def dashboard():
    conn = get_db()
    latest_scan = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
    ).fetchone()
    active_alerts = conn.execute(
        "SELECT * FROM events WHERE status = 'Active' ORDER BY id DESC LIMIT 5"
    ).fetchall()
    active_count = conn.execute(
        "SELECT COUNT(*) c FROM events WHERE status = 'Active'"
    ).fetchone()["c"]
    baseline = conn.execute(
        "SELECT * FROM baseline ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    folder = get_monitored_folder()

    stats = {
        "total": latest_scan["total_files"] if latest_scan else 0,
        "unchanged": latest_scan["unchanged"] if latest_scan else 0,
        "modified": latest_scan["modified"] if latest_scan else 0,
        "added": latest_scan["added"] if latest_scan else 0,
        "deleted": latest_scan["deleted"] if latest_scan else 0,
        "active_alerts": active_count,
    }

    return render_template(
        "dashboard.html",
        stats=stats,
        latest_scan=latest_scan,
        active_alerts=active_alerts,
        baseline=baseline,
        folder=folder,
    )


# ---------------------------------------------------------------------------
# Monitored Folder / Baseline / Scan
# ---------------------------------------------------------------------------

@app.route("/folder", methods=["GET", "POST"])
@login_required
def folder_page():
    if request.method == "POST":
        folder_path = request.form.get("folder_path", "").strip()
        scan_subfolders = 1 if request.form.get("scan_subfolders") == "on" else 0

        if not folder_path or not os.path.exists(folder_path):
            flash("That path does not exist on this machine.", "error")
            return redirect(url_for("folder_page"))

        conn = get_db()
        conn.execute(
            "INSERT INTO monitored_folder (folder_path, scan_subfolders, set_at) VALUES (?, ?, ?)",
            (folder_path, scan_subfolders, now_iso()),
        )
        conn.commit()
        conn.close()
        flash("Monitored folder updated.", "success")
        return redirect(url_for("folder_page"))

    folder = get_monitored_folder()
    conn = get_db()
    baseline = conn.execute(
        "SELECT * FROM baseline ORDER BY id DESC LIMIT 1"
    ).fetchone()
    file_count = None
    if baseline:
        file_count = conn.execute(
            "SELECT COUNT(*) c FROM baseline_files WHERE baseline_id = ?",
            (baseline["id"],),
        ).fetchone()["c"]
    latest_scan = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    return render_template(
        "folder.html",
        folder=folder,
        baseline=baseline,
        file_count=file_count,
        latest_scan=latest_scan,
    )


@app.route("/api/create-baseline", methods=["POST"])
@login_required
def api_create_baseline():
    folder = get_monitored_folder()
    if not folder:
        return jsonify({"ok": False, "error": "No monitored folder selected."}), 400

    baseline_id, count = scanner.create_baseline(
        folder["folder_path"], recursive=bool(folder["scan_subfolders"])
    )
    return jsonify({"ok": True, "baseline_id": baseline_id, "file_count": count})


@app.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    folder = get_monitored_folder()
    if not folder:
        return jsonify({"ok": False, "error": "No monitored folder selected."}), 400

    scan_id = scanner.run_scan(
        folder["folder_path"], recursive=bool(folder["scan_subfolders"])
    )
    if scan_id is None:
        return jsonify({"ok": False, "error": "No baseline exists yet. Create one first."}), 400

    return jsonify({"ok": True, "scan_id": scan_id, "redirect": url_for("integrity_scan", scan_id=scan_id)})


# ---------------------------------------------------------------------------
# Integrity Scan results
# ---------------------------------------------------------------------------

@app.route("/scan")
@app.route("/scan/<int:scan_id>")
@login_required
def integrity_scan(scan_id=None):
    conn = get_db()
    if scan_id is None:
        scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    else:
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

    results = []
    if scan:
        rows = conn.execute(
            "SELECT * FROM scan_results WHERE scan_id = ? ORDER BY "
            "CASE status WHEN 'MODIFIED' THEN 0 WHEN 'ADDED' THEN 1 WHEN 'DELETED' THEN 2 ELSE 3 END, file_name",
            (scan["id"],),
        ).fetchall()
        # Convert sqlite3.Row -> plain dict so it can be JSON-serialized
        # for the "View Details" modal on the scan results page.
        results = [dict(row) for row in rows]
    conn.close()

    return render_template("scan.html", scan=scan, results=results)


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------

@app.route("/alerts")
@login_required
def alerts_page():
    conn = get_db()
    active = conn.execute(
        "SELECT * FROM events WHERE status = 'Active' ORDER BY id DESC"
    ).fetchall()
    resolved = conn.execute(
        "SELECT * FROM events WHERE status = 'Resolved' ORDER BY id DESC LIMIT 20"
    ).fetchall()
    conn.close()
    return render_template("alerts.html", active=active, resolved=resolved)


@app.route("/api/alerts/<int:event_id>/resolve", methods=["POST"])
@login_required
def resolve_alert(event_id):
    conn = get_db()
    conn.execute("UPDATE events SET status = 'Resolved' WHERE id = ?", (event_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/alerts/<int:event_id>/dismiss", methods=["POST"])
@login_required
def dismiss_alert(event_id):
    conn = get_db()
    conn.execute("UPDATE events SET status = 'Dismissed' WHERE id = ?", (event_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/alerts/<int:event_id>/delete", methods=["POST"])
@login_required
def delete_alert(event_id):
    password = request.form.get("password", "")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()

    if get_setting("require_password_delete_event", "1") == "1":
        if not user or not check_password_hash(user["password_hash"], password):
            conn.close()
            return jsonify({"ok": False, "error": "Incorrect password."}), 403

    conn.execute("DELETE FROM events WHERE id = ?", (event_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Event History
# ---------------------------------------------------------------------------

@app.route("/events")
@login_required
def events_page():
    conn = get_db()
    events = conn.execute("SELECT * FROM events ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("events.html", events=events)


# ---------------------------------------------------------------------------
# Scan History
# ---------------------------------------------------------------------------

@app.route("/history")
@login_required
def history_page():
    conn = get_db()
    scans = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("history.html", scans=scans)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

@app.route("/reports")
@login_required
def reports_page():
    data = reports.build_report_data()
    return render_template("reports.html", data=data)


@app.route("/reports/download")
@login_required
def download_report():
    output_path = os.path.join(
        os.path.dirname(__file__), "instance", "integrity_report.pdf"
    )
    reports.generate_pdf(output_path)
    return send_file(output_path, as_attachment=True, download_name="integrity_report.pdf")


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    if request.method == "POST":
        checkbox_keys = [
            "keep_scan_history",
            "require_confirm_baseline",
            "require_password_delete_event",
        ]
        for key in checkbox_keys:
            set_setting(key, "1" if request.form.get(key) == "on" else "0")

        set_setting("session_timeout_minutes", request.form.get("session_timeout_minutes", "30"))
        set_setting("theme", request.form.get("theme", "dark"))

        # Password change
        new_password = request.form.get("new_password", "").strip()
        if new_password:
            conn = get_db()
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(new_password), session["user_id"]),
            )
            conn.commit()
            conn.close()
            flash("Password updated.", "success")

        flash("Settings saved.", "success")
        return redirect(url_for("settings_page"))

    settings = {
        "scan_subfolders": get_setting("scan_subfolders", "1"),
        "hash_algorithm": get_setting("hash_algorithm", "SHA-256"),
        "keep_scan_history": get_setting("keep_scan_history", "1"),
        "require_confirm_baseline": get_setting("require_confirm_baseline", "1"),
        "require_password_delete_event": get_setting("require_password_delete_event", "1"),
        "session_timeout_minutes": get_setting("session_timeout_minutes", "30"),
        "theme": get_setting("theme", "dark"),
    }
    return render_template("settings.html", settings=settings)


# ---------------------------------------------------------------------------
# About
# ---------------------------------------------------------------------------

@app.route("/about")
@login_required
def about_page():
    return render_template("about.html")


# ---------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    ensure_default_user()
    print("=" * 60)
    print(" File Integrity Monitor starting...")
    print(f" Default login -> username: {DEFAULT_USERNAME}  password: {DEFAULT_PASSWORD}")
    print(" Change the password from Settings after logging in.")
    print(" Open: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=False, port=5000)
