"""Shared helpers for the test suite (unittest + Flask test client)."""
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _path in (str(ROOT), str(Path(__file__).resolve().parent)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from cryptography.fernet import Fernet  # noqa: E402

import app as app_module  # noqa: E402
from app import ANON_CSRF_COOKIE, SESSION_COOKIE, create_app  # noqa: E402
from security import sign  # noqa: E402

SECRET_KEY = "t" * 64
PASSWORD = "Str0ng!Passw0rd#1"
NEW_PASSWORD = "An0ther!Passw0rd#2"
JSON_HEADERS = {"Accept": "application/json", "X-Requested-With": "fetch"}

_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

# Generous limits so ordinary tests never trip the limiter; rate-limit tests override them.
_TEST_RATE_LIMITS = {
    "login": (200, 60), "register": (200, 60), "forgot": (200, 60), "forgot_email": (200, 60),
    "reset": (200, 60), "password_change": (200, 60), "write": (2000, 60),
}


def make_app(**overrides):
    """Build an isolated app on a temporary database. Returns (app, tmp_dir, mails)."""
    tmp_dir = tempfile.mkdtemp(prefix="stm-test-")
    mails: list[tuple[str, str]] = []
    config = {
        "TESTING": True,
        "DATABASE": str(Path(tmp_dir) / "test.db"),
        "SECRET_KEY": SECRET_KEY,
        "FERNET_KEY": Fernet.generate_key().decode(),
        "HTTPS": False,
        "ARGON2_TIME_COST": 1,
        "ARGON2_MEMORY_KIB": 8192,
        "ARGON2_PARALLELISM": 1,
        "RESET_EMAIL_SENDER": lambda email, link: mails.append((email, link)),
        "RATE_LIMITS": dict(_TEST_RATE_LIMITS),
    }
    config["RATE_LIMITS"].update(overrides.pop("RATE_LIMITS", {}))
    config.update(overrides)
    return create_app(config), tmp_dir, mails


def extract_csrf(html: str) -> str:
    """Read the CSRF token out of a rendered form."""
    match = _CSRF_RE.search(html)
    if not match:
        raise AssertionError("no csrf_token field found in the page")
    return match.group(1)


def normalise(html: str, *volatile: str) -> str:
    """Remove per-request values so two pages can be compared byte for byte."""
    html = _CSRF_RE.sub('name="csrf_token" value="X"', html)
    for value in volatile:
        html = html.replace(value, "@@")
    return html


class AppTestCase(unittest.TestCase):
    """Each test gets a fresh app, database, rate limiter and mail outbox."""

    config: dict = {}

    def setUp(self):
        overrides = {k: (dict(v) if isinstance(v, dict) else v) for k, v in self.config.items()}
        self.app, self.tmp_dir, self.mails = make_app(**overrides)
        self.db_path = self.app.config["DATABASE"]

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------ database
    def sql(self, query: str, params=()):
        """Run a statement on a raw (privileged) connection; returns the fetched rows."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
            conn.commit()
            return rows

    def scalar(self, query: str, params=()):
        rows = self.sql(query, params)
        return rows[0][0] if rows else None

    # -------------------------------------------------------------- client
    def client(self):
        return self.app.test_client()

    def session_token(self, client):
        cookie = client.get_cookie(SESSION_COOKIE)
        return cookie.value if cookie else None

    def csrf(self, client) -> str:
        """The valid CSRF token for this client's current state (session or anonymous)."""
        token = self.session_token(client)
        if token:
            return sign(SECRET_KEY, "csrf", token)
        if client.get_cookie(ANON_CSRF_COOKIE) is None:
            client.get("/login")  # any public page issues the anonymous CSRF cookie
        return sign(SECRET_KEY, "anon-csrf", client.get_cookie(ANON_CSRF_COOKIE).value)

    def post(self, client, path, data=None, csrf=True, as_json=False, **kwargs):
        data = dict(data or {})
        if csrf is True:
            data["csrf_token"] = self.csrf(client)
        elif csrf:
            data["csrf_token"] = csrf
        headers = dict(kwargs.pop("headers", {}))
        if as_json:
            headers.update(JSON_HEADERS)
        return client.post(path, data=data, headers=headers, **kwargs)

    # --------------------------------------------------------------- users
    def register(self, client, email, password=PASSWORD, confirm=None):
        return self.post(client, "/register", {
            "email": email, "password": password,
            "confirm_password": password if confirm is None else confirm})

    def login(self, client, email, password=PASSWORD):
        return self.post(client, "/login", {"email": email, "password": password})

    def new_user(self, email, password=PASSWORD):
        """Register + log in. Returns a logged-in client."""
        client = self.client()
        self.assertEqual(self.register(client, email, password).status_code, 303)
        self.assertEqual(self.login(client, email, password).status_code, 303)
        self.assertIsNotNone(self.session_token(client))
        return client

    def user_id(self, email):
        return self.scalar("SELECT id FROM users WHERE email = ?", (email,))

    # --------------------------------------------------------------- tasks
    def create_task(self, client, title, details="", due_date="", status="pending") -> str:
        """Create a task through the form. Returns its public_id."""
        response = self.post(client, "/tasks/new", {
            "title": title, "details": details, "due_date": due_date, "status": status})
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True)[:300])
        match = re.search(r"/tasks/([A-Za-z0-9_-]+)/created$", response.headers["Location"])
        self.assertIsNotNone(match, response.headers["Location"])
        return match.group(1)

    # ---------------------------------------------------------- assertions
    def assertRedirects(self, response, target, codes=(302, 303)):
        self.assertIn(response.status_code, codes)
        self.assertTrue(response.headers["Location"].endswith(target),
                        f"{response.headers['Location']!r} does not end with {target!r}")

    def assertSessionCookieCleared(self, response):
        cleared = [c for c in response.headers.getlist("Set-Cookie") if c.startswith(SESSION_COOKIE + "=")]
        self.assertTrue(cleared, "no Set-Cookie header clearing the session cookie")
        self.assertTrue(any("Max-Age=0" in c or "1970" in c for c in cleared), cleared)


__all__ = ["AppTestCase", "JSON_HEADERS", "NEW_PASSWORD", "PASSWORD", "ROOT", "SECRET_KEY",
           "app_module", "extract_csrf", "make_app", "normalise"]
