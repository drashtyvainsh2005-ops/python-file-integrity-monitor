"""
Core File Integrity Monitor scanning logic:
- recursive file discovery
- SHA-256 hashing
- baseline creation
- baseline vs current-state comparison
"""
import os
import hashlib
from db import get_db, now_iso, now_display


def compute_sha256(file_path, chunk_size=65536):
    sha = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                sha.update(chunk)
        return sha.hexdigest()
    except (OSError, PermissionError):
        return None


def discover_files(target_path, recursive=True):
    """
    Yield (absolute_path, relative_path) for every file under target_path.
    target_path may be a single file OR a folder. A single file yields
    itself, using its own file name as the relative path.
    """
    target_path = os.path.abspath(target_path)

    if os.path.isfile(target_path):
        yield target_path, os.path.basename(target_path)
        return

    if recursive:
        for root, _dirs, files in os.walk(target_path):
            for name in files:
                abs_path = os.path.join(root, name)
                rel_path = os.path.relpath(abs_path, target_path)
                yield abs_path, rel_path
    else:
        for name in os.listdir(target_path):
            abs_path = os.path.join(target_path, name)
            if os.path.isfile(abs_path):
                yield abs_path, name


def create_baseline(folder_path, recursive=True):
    """Scan folder_path and store a new baseline snapshot. Returns baseline_id."""
    conn = get_db()
    c = conn.cursor()

    c.execute(
        "INSERT INTO baseline (created_at, folder_path) VALUES (?, ?)",
        (now_iso(), folder_path),
    )
    baseline_id = c.lastrowid

    count = 0
    for abs_path, rel_path in discover_files(folder_path, recursive):
        digest = compute_sha256(abs_path)
        if digest is None:
            continue
        try:
            stat = os.stat(abs_path)
        except OSError:
            continue
        c.execute(
            """INSERT INTO baseline_files
               (baseline_id, relative_path, file_name, size, sha256, last_modified)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                baseline_id,
                rel_path,
                os.path.basename(rel_path),
                stat.st_size,
                digest,
                now_iso(),
            ),
        )
        count += 1

    conn.commit()
    conn.close()
    return baseline_id, count


def get_latest_baseline(conn):
    row = conn.execute(
        "SELECT * FROM baseline ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row


def run_scan(folder_path, recursive=True):
    """
    Compare current folder state against the latest baseline.
    Creates a scan record, per-file scan_results, and security events
    for any modified / added / deleted files. Returns the scan_id.
    """
    conn = get_db()
    baseline = get_latest_baseline(conn)
    if baseline is None:
        conn.close()
        return None

    baseline_files = conn.execute(
        "SELECT * FROM baseline_files WHERE baseline_id = ?", (baseline["id"],)
    ).fetchall()
    baseline_map = {row["relative_path"]: row for row in baseline_files}

    current_map = {}
    for abs_path, rel_path in discover_files(folder_path, recursive):
        digest = compute_sha256(abs_path)
        if digest is None:
            continue
        try:
            stat = os.stat(abs_path)
        except OSError:
            continue
        current_map[rel_path] = {
            "abs_path": abs_path,
            "size": stat.st_size,
            "sha256": digest,
        }

    unchanged = modified = added = deleted = 0
    results = []

    # Modified / unchanged
    for rel_path, base_row in baseline_map.items():
        if rel_path in current_map:
            cur = current_map[rel_path]
            if cur["sha256"] != base_row["sha256"]:
                modified += 1
                results.append(
                    dict(
                        relative_path=rel_path,
                        file_name=os.path.basename(rel_path),
                        status="MODIFIED",
                        previous_sha256=base_row["sha256"],
                        current_sha256=cur["sha256"],
                        size=cur["size"],
                    )
                )
            else:
                unchanged += 1
        else:
            deleted += 1
            results.append(
                dict(
                    relative_path=rel_path,
                    file_name=os.path.basename(rel_path),
                    status="DELETED",
                    previous_sha256=base_row["sha256"],
                    current_sha256=None,
                    size=None,
                )
            )

    # Added
    for rel_path, cur in current_map.items():
        if rel_path not in baseline_map:
            added += 1
            results.append(
                dict(
                    relative_path=rel_path,
                    file_name=os.path.basename(rel_path),
                    status="ADDED",
                    previous_sha256=None,
                    current_sha256=cur["sha256"],
                    size=cur["size"],
                )
            )

    total_files = len(current_map)
    result_label = "CHANGES DETECTED" if (modified or added or deleted) else "NO CHANGES"

    c = conn.cursor()
    c.execute(
        """INSERT INTO scans
           (timestamp, total_files, unchanged, modified, added, deleted, result)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (now_iso(), total_files, unchanged, modified, added, deleted, result_label),
    )
    scan_id = c.lastrowid

    detected_time = now_display()
    for r in results:
        c.execute(
            """INSERT INTO scan_results
               (scan_id, relative_path, file_name, status, previous_sha256,
                current_sha256, size, last_modified, detected_time)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_id,
                r["relative_path"],
                r["file_name"],
                r["status"],
                r["previous_sha256"],
                r["current_sha256"],
                r["size"],
                now_iso(),
                detected_time,
            ),
        )

        descriptions = {
            "MODIFIED": "SHA-256 mismatch detected.",
            "ADDED": "New file detected in monitored folder.",
            "DELETED": "File is missing from monitored folder.",
        }
        c.execute(
            """INSERT INTO events
               (timestamp, event_type, relative_path, file_name, description, status, scan_id)
               VALUES (?, ?, ?, ?, ?, 'Active', ?)""",
            (
                now_iso(),
                r["status"],
                r["relative_path"],
                r["file_name"],
                descriptions[r["status"]],
                scan_id,
            ),
        )

    conn.commit()
    conn.close()
    return scan_id
