"""SQLite access with a least-privilege authorizer and a per-query timeout.

The request connection can only read/write the application tables, with the
operations listed in TABLE_PERMISSIONS. Everything else (DROP, ALTER, ATTACH,
PRAGMA, CREATE, access to sqlite_master...) is denied by SQLite itself, so even
an injected statement could not change the schema or reach other data stores.
"""
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, g

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"

_READ = sqlite3.SQLITE_READ
_INSERT = sqlite3.SQLITE_INSERT
_UPDATE = sqlite3.SQLITE_UPDATE
_DELETE = sqlite3.SQLITE_DELETE
_FUNCTION = getattr(sqlite3, "SQLITE_FUNCTION", 31)

# table -> operations the web application may perform on it
TABLE_PERMISSIONS = {
    "users": {_READ, _INSERT, _UPDATE},
    "sessions": {_READ, _INSERT, _UPDATE, _DELETE},
    "tasks": {_READ, _INSERT, _UPDATE, _DELETE},
    "audit_log": {_READ, _INSERT},  # append-only: no UPDATE, no DELETE
    "password_resets": {_READ, _INSERT, _UPDATE, _DELETE},
}
ALLOWED_FUNCTIONS = {"count", "sum", "min", "max", "coalesce", "lower", "length"}


def _authorizer(action, arg1, arg2, _dbname, _source):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if action in (_READ, _INSERT, _UPDATE, _DELETE):
        allowed = TABLE_PERMISSIONS.get(arg1)
        return sqlite3.SQLITE_OK if allowed and action in allowed else sqlite3.SQLITE_DENY
    if action == _FUNCTION:
        return sqlite3.SQLITE_OK if str(arg2).lower() in ALLOWED_FUNCTIONS else sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


class Database:
    """Thin wrapper: parameterised queries only, autocommit, explicit transactions."""

    def __init__(self, path: str, timeout_seconds: float = 3.0):
        self.timeout_seconds = timeout_seconds
        self._deadline = None
        self._in_transaction = False
        self.conn = sqlite3.connect(path, timeout=5, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.set_progress_handler(self._check_deadline, 5000)
        self.conn.set_authorizer(_authorizer)  # must be last: PRAGMA is denied afterwards

    def _check_deadline(self) -> int:
        # A non-zero return value makes SQLite abort the running statement.
        return 1 if self._deadline is not None and time.monotonic() > self._deadline else 0

    def _run(self, sql: str, params, fetch: str | None):
        self._deadline = time.monotonic() + self.timeout_seconds
        try:
            cursor = self.conn.execute(sql, tuple(params))
            if fetch == "one":
                return cursor.fetchone()
            if fetch == "all":
                return cursor.fetchall()
            return cursor
        finally:
            self._deadline = None

    def execute(self, sql: str, params=()):
        return self._run(sql, params, None)

    def one(self, sql: str, params=()):
        return self._run(sql, params, "one")

    def all(self, sql: str, params=()):
        return self._run(sql, params, "all")

    @contextmanager
    def transaction(self):
        if self._in_transaction:  # already inside one: join it
            yield
            return
        self.conn.execute("BEGIN IMMEDIATE")
        self._in_transaction = True
        try:
            yield
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        finally:
            self._in_transaction = False

    def close(self) -> None:
        self.conn.close()


def init_db(path: str) -> None:
    """Create missing tables. Uses a separate, privileged connection (no authorizer)."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def get_db() -> Database:
    if "db" not in g:
        g.db = Database(current_app.config["DATABASE"], current_app.config["QUERY_TIMEOUT_SECONDS"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()
