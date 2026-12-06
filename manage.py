"""Maintenance commands:  python manage.py <command>

  init-db            create the database tables (safe to run again)
  integrity-update   rewrite integrity_manifest.json after intended source changes
  integrity-check    compare the source files with the manifest
  audit-verify       verify the audit log hash chain
  cleanup            delete expired sessions and old password-reset tokens
"""
import sqlite3
import sys
import time

import audit
import integrity
from config import load_config
from database import init_db


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""

    if command == "integrity-update":
        print(f"Integrity manifest updated ({integrity.write_manifest()} files).")
        return 0

    if command == "integrity-check":
        ok, report = integrity.verify()
        if ok:
            print("Integrity OK: all source files match the manifest.")
            return 0
        for kind, names in report.items():
            for name in names:
                print(f"{kind}: {name}")
        return 1

    config = load_config()

    if command == "init-db":
        init_db(config["DATABASE"])
        print(f"Database ready: {config['DATABASE']}")
        return 0

    if command == "audit-verify":
        init_db(config["DATABASE"])
        conn = sqlite3.connect(config["DATABASE"])
        ok, count, bad_id = audit.verify_chain(conn)
        conn.close()
        if ok:
            print(f"Audit chain OK ({count} entries).")
            return 0
        print(f"Audit chain BROKEN at entry id {bad_id} (after {count} valid entries).")
        return 1

    if command == "cleanup":
        init_db(config["DATABASE"])
        now = int(time.time())
        conn = sqlite3.connect(config["DATABASE"])
        sessions = conn.execute(
            "DELETE FROM sessions WHERE revoked = 1 OR expires_at <= ? OR last_seen <= ?",
            (now, now - config["SESSION_IDLE_SECONDS"])).rowcount
        resets = conn.execute("DELETE FROM password_resets WHERE used = 1 OR expires_at <= ?", (now,)).rowcount
        conn.commit()
        conn.close()
        print(f"Removed {sessions} dead sessions and {resets} old reset tokens.")
        return 0

    print(__doc__)
    return 0 if command in ("", "help", "-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
