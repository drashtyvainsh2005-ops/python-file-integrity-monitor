"""
Database layer for File Integrity Monitor.
Uses plain sqlite3 (no ORM) so the project has minimal dependencies.
"""
import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "fim.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_db()
    c = conn.cursor()

    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitored_folder (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            folder_path TEXT NOT NULL,
            scan_subfolders INTEGER NOT NULL DEFAULT 1,
            set_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS baseline (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            folder_path TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS baseline_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            baseline_id INTEGER NOT NULL REFERENCES baseline(id) ON DELETE CASCADE,
            relative_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            last_modified TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            total_files INTEGER NOT NULL,
            unchanged INTEGER NOT NULL,
            modified INTEGER NOT NULL,
            added INTEGER NOT NULL,
            deleted INTEGER NOT NULL,
            result TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            relative_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            status TEXT NOT NULL,
            previous_sha256 TEXT,
            current_sha256 TEXT,
            size INTEGER,
            last_modified TEXT,
            detected_time TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL
        );
        """
    )
    conn.commit()

    # Seed default settings if not present
    defaults = {
        "scan_subfolders": "1",
        "hash_algorithm": "SHA-256",
        "keep_scan_history": "1",
        "require_confirm_baseline": "1",
        "require_password_delete_event": "1",
        "session_timeout_minutes": "30",
        "theme": "dark",
    }
    for k, v in defaults.items():
        c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
    conn.commit()
    conn.close()


def now_iso():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def now_display():
    return datetime.now().strftime("%d %b %Y, %I:%M %p")
