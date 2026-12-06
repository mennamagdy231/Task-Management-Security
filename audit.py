"""Hash-chained audit log.

Each entry stores the hash of the previous entry, so editing or deleting a row
breaks the chain and is detected by `python manage.py audit-verify`.
Never pass passwords, tokens or task content as `detail`.
"""
import hashlib
import json
import time

from flask import g, has_request_context, request

from database import get_db

GENESIS_HASH = "0" * 64
_UNSET = object()

LABELS = {
    "register": "Account created",
    "register_duplicate": "Sign-up attempt for an existing account",
    "login": "Log in",
    "logout": "Log out",
    "account_locked": "Account temporarily locked",
    "password_change": "Password changed",
    "password_reset_request": "Password reset requested",
    "password_reset_email": "Password reset instructions sent",
    "password_reset": "Password reset",
    "session_expired": "Session ended",
    "task_create": "Task created",
    "task_update": "Task updated",
    "task_status": "Task status changed",
    "task_delete": "Task deleted",
    "task_clear_completed": "Completed tasks cleared",
    "csrf_failure": "Blocked request (CSRF)",
    "rate_limited": "Too many requests",
}


def label_for(action: str) -> str:
    return LABELS.get(action, action.replace("_", " ").capitalize())


def _entry_hash(prev_hash, ts, user_id, action, success, detail, ip) -> str:
    payload = json.dumps([prev_hash, ts, user_id, action, success, detail, ip], separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record(action: str, success: bool = True, detail: str = "", user_id=_UNSET) -> None:
    """Append one entry. `user_id` defaults to the logged-in user, if any."""
    db = get_db()
    if user_id is _UNSET:
        user = g.get("user")
        user_id = user["id"] if user else None
    ip = (request.remote_addr or "") if has_request_context() else ""
    ts = int(time.time())
    success_int = 1 if success else 0
    detail = str(detail)[:200]
    with db.transaction():
        last = db.one("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
        prev_hash = last["entry_hash"] if last else GENESIS_HASH
        entry_hash = _entry_hash(prev_hash, ts, user_id, action, success_int, detail, ip)
        db.execute(
            "INSERT INTO audit_log (ts, user_id, action, success, detail, ip, prev_hash, entry_hash)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, user_id, action, success_int, detail, ip, prev_hash, entry_hash),
        )


def recent_for_user(user_id: int, limit: int = 10) -> list[dict]:
    rows = get_db().all(
        "SELECT ts, action, success, detail, ip FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT ?",
        (user_id, int(limit)),
    )
    return [
        {"ts": r["ts"], "action": r["action"], "label": label_for(r["action"]),
         "success": bool(r["success"]), "ip": r["ip"]}
        for r in rows
    ]


def verify_chain(conn) -> tuple[bool, int, int | None]:
    """Check the whole chain on a raw sqlite3 connection. Returns (ok, entries, first_bad_id)."""
    prev_hash = GENESIS_HASH
    count = 0
    for row in conn.execute(
        "SELECT id, ts, user_id, action, success, detail, ip, prev_hash, entry_hash FROM audit_log ORDER BY id"
    ):
        row_id, ts, user_id, action, success, detail, ip, stored_prev, stored_hash = row
        expected = _entry_hash(prev_hash, ts, user_id, action, success, detail, ip)
        if stored_prev != prev_hash or stored_hash != expected:
            return False, count, row_id
        prev_hash = stored_hash
        count += 1
    return True, count, None
