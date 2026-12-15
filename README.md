# File Integrity Monitor

A local cybersecurity web application that monitors a selected folder on your
PC and detects whether files have been **modified, added, or deleted**, by
comparing SHA-256 hashes against a trusted baseline snapshot.

Built with Flask + SQLite. Runs entirely on your own machine — no cloud,
no external services, no internet connection required.

## Features
- Login screen with securely hashed passwords (Werkzeug/scrypt-based)
- Recursive folder scanning with SHA-256 hashing
- Baseline creation and explicit "Update Baseline" workflow
- Dashboard with live stats (unchanged / modified / added / deleted)
- File integrity table with per-file detail view
- Security Alerts with Resolve / Dismiss / Delete (password-confirmed)
- Full Security Event Log and Scan History
- Downloadable PDF integrity report
- Settings page (session timeout, history retention, password change, etc.)

## Setup

1. Install Python 3.10+ if you don't already have it.
2. Open a terminal in this folder and install dependencies:

   ```
   pip install -r requirements.txt
   ```

3. Run the app:

   ```
   python app.py
   ```

4. Open your browser to **http://127.0.0.1:5000**

5. Log in with the default account:
   - Username: `admin`
   - Password: `admin123`

   Change this password immediately from the **Settings** page.

## How to use it (demo flow)

1. Go to **Monitored Folder** and enter the full path of a folder on your PC
   (e.g. `C:\Users\You\Documents\ImportantFiles` or `/home/you/ImportantFiles`).
2. Click **Create Baseline** — this records the trusted SHA-256 fingerprint
   of every file in the folder.
3. Modify, add, or delete a file in that folder using File Explorer/Finder.
4. Come back and click **Verify Integrity / Scan Now**.
5. The scan results table will show exactly what changed, and a matching
   alert appears under **Security Alerts**.
6. If a change was intentional, click **Resolve**. If you want it removed
   entirely, use **Delete Permanently** (requires your password).
7. Check **Reports** to download a PDF summary at any time.

## Notes
- The SQLite database is created automatically at `instance/fim.db` on
  first run.
- A detected change does **not** mean malware — it only means the file
  differs from your saved baseline. See the **About** page in the app for
  the full list of limitations and future scope.
