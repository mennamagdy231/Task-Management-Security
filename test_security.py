"""Core security model: 29 tests.

Run from the project root:  python -m unittest discover -s tests -v
"""
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import NEW_PASSWORD, PASSWORD, AppTestCase, app_module, normalise  # noqa: E402

from markupsafe import escape  # noqa: E402

import audit  # noqa: E402
import integrity  # noqa: E402
from database import Database  # noqa: E402
from security import (GENERIC_LOGIN_ERROR, TITLE_MAX, parse_task_form, validate_email,  # noqa: E402
                      validate_password)

EXPECTED_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "form-action 'self'; frame-ancestors 'none'")


class PasswordAndLoginTests(AppTestCase):
    config = {"LOCKOUT_THRESHOLD": 3, "RATE_LIMITS": {"login": (200, 60)}}

    def test_password_is_stored_as_argon2id_hash(self):
        self.register(self.client(), "alice@example.com")
        stored = self.scalar("SELECT password_hash FROM users WHERE email = ?", ("alice@example.com",))
        self.assertTrue(stored.startswith("$argon2id$"))
        self.assertNotIn(PASSWORD, stored)

    def test_login_error_is_generic_for_unknown_email_and_wrong_password(self):
        self.register(self.client(), "alice@example.com")
        wrong = self.login(self.client(), "alice@example.com", "Wr0ng!Passw0rd#9")
        unknown = self.login(self.client(), "nobody@example.com", "Wr0ng!Passw0rd#9")
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertIn(GENERIC_LOGIN_ERROR, wrong.get_data(as_text=True))
        self.assertEqual(normalise(wrong.get_data(as_text=True), "alice@example.com"),
                         normalise(unknown.get_data(as_text=True), "nobody@example.com"))

    def test_account_locks_after_repeated_failures_without_revealing_it(self):
        self.register(self.client(), "alice@example.com")
        for _ in range(3):
            self.assertEqual(self.login(self.client(), "alice@example.com", "Wr0ng!Passw0rd#9").status_code, 401)
        self.assertGreater(self.scalar("SELECT locked_until FROM users WHERE email = ?", ("alice@example.com",)), 0)

        client = self.client()
        locked = self.login(client, "alice@example.com", PASSWORD)  # correct password, locked account
        self.assertEqual(locked.status_code, 401)
        self.assertIsNone(self.session_token(client))
        unknown = self.login(self.client(), "nobody@example.com", PASSWORD)
        self.assertEqual(normalise(locked.get_data(as_text=True), "alice@example.com"),
                         normalise(unknown.get_data(as_text=True), "nobody@example.com"))

        self.sql("UPDATE users SET locked_until = 1 WHERE email = ?", ("alice@example.com",))  # lock elapsed
        self.assertEqual(self.login(self.client(), "alice@example.com", PASSWORD).status_code, 303)

    def test_register_does_not_auto_login_and_duplicate_gets_identical_response(self):
        first_client, second_client = self.client(), self.client()
        first = self.register(first_client, "alice@example.com")
        duplicate = self.register(second_client, "alice@example.com", NEW_PASSWORD)
        self.assertEqual(first.status_code, duplicate.status_code)
        self.assertEqual(first.headers["Location"], duplicate.headers["Location"])
        self.assertEqual(normalise(first_client.get("/login").get_data(as_text=True)),
                         normalise(second_client.get("/login").get_data(as_text=True)))
        self.assertIsNone(self.session_token(first_client))
        self.assertRedirects(first_client.get("/dashboard"), "/login")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 1)
        # The duplicate attempt must not have replaced the original password.
        self.assertEqual(self.login(self.client(), "alice@example.com", NEW_PASSWORD).status_code, 401)
        self.assertEqual(self.login(self.client(), "alice@example.com", PASSWORD).status_code, 303)


class LimitsTests(AppTestCase):
    config = {"RATE_LIMITS": {"login": (3, 60)}}

    def test_login_rate_limit_returns_429_with_retry_after(self):
        client = self.client()
        for _ in range(3):
            self.assertEqual(self.login(client, "alice@example.com", "x").status_code, 401)
        limited = self.login(client, "alice@example.com", "x")
        self.assertEqual(limited.status_code, 429)
        self.assertGreaterEqual(int(limited.headers["Retry-After"]), 1)

    def test_oversized_request_body_is_rejected_with_413(self):
        client = self.client()
        response = self.post(client, "/login", {"email": "a@example.com", "password": "x" * 200_000})
        self.assertEqual(response.status_code, 413)


class SessionTests(AppTestCase):

    def test_session_cookie_is_httponly_and_only_its_hash_is_stored(self):
        client = self.client()
        self.register(client, "alice@example.com")
        response = self.login(client, "alice@example.com")
        cookie = next(c for c in response.headers.getlist("Set-Cookie") if c.startswith("stm_session="))
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        token = self.session_token(client)
        row = self.sql("SELECT * FROM sessions")[0]
        self.assertEqual(row["token_hash"], hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token, [str(value) for value in tuple(row)])

    def test_idle_session_expires(self):
        client = self.new_user("alice@example.com")
        self.assertEqual(client.get("/dashboard").status_code, 200)
        idle = self.app.config["SESSION_IDLE_SECONDS"]
        self.sql("UPDATE sessions SET last_seen = last_seen - ?", (idle + 5,))
        self.assertRedirects(client.get("/dashboard"), "/session-expired")
        self.assertRedirects(client.get("/dashboard"), "/login")  # cookie is gone now

    def test_absolute_session_lifetime_expires(self):
        client = self.new_user("alice@example.com")
        self.sql("UPDATE sessions SET expires_at = 1")
        self.assertRedirects(client.get("/tasks"), "/session-expired")

    def test_logout_revokes_the_session_server_side(self):
        client = self.new_user("alice@example.com")
        token = self.session_token(client)
        self.assertRedirects(self.post(client, "/logout"), "/")
        self.assertEqual(self.scalar("SELECT revoked FROM sessions"), 1)
        replay = self.client()
        replay.set_cookie("stm_session", token)  # a stolen copy of the old cookie
        self.assertRedirects(replay.get("/dashboard"), "/session-expired")

    def test_password_change_revokes_other_sessions_but_keeps_current(self):
        current = self.new_user("alice@example.com")
        other = self.client()
        self.login(other, "alice@example.com")
        self.assertEqual(other.get("/dashboard").status_code, 200)

        response = self.post(current, "/account/password", {
            "current_password": PASSWORD, "new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD})
        self.assertRedirects(response, "/account")
        self.assertEqual(current.get("/dashboard").status_code, 200)
        self.assertRedirects(other.get("/dashboard"), "/session-expired")
        self.assertEqual(self.login(self.client(), "alice@example.com", PASSWORD).status_code, 401)
        self.assertEqual(self.login(self.client(), "alice@example.com", NEW_PASSWORD).status_code, 303)

    def test_password_change_requires_the_current_password(self):
        client = self.new_user("alice@example.com")
        before = self.scalar("SELECT password_hash FROM users")
        response = self.post(client, "/account/password", {
            "current_password": "Wr0ng!Passw0rd#9", "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.scalar("SELECT password_hash FROM users"), before)
        self.assertNotIn(NEW_PASSWORD, response.get_data(as_text=True))

    def test_protected_pages_require_login(self):
        client = self.client()
        for path in ("/dashboard", "/tasks", "/tasks/new", "/account", "/logout/confirm",
                     "/tasks/AAAAAAAAAAAAAAAAAAAAAA", "/tasks/AAAAAAAAAAAAAAAAAAAAAA/edit"):
            self.assertRedirects(client.get(path), "/login")


class CsrfTests(AppTestCase):

    def test_missing_csrf_token_is_rejected_when_logged_in(self):
        client = self.new_user("alice@example.com")
        response = self.post(client, "/tasks/new", {"title": "No token"}, csrf=False)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 0)

    def test_invalid_or_foreign_csrf_token_is_rejected(self):
        alice = self.new_user("alice@example.com")
        bob = self.new_user("bob@example.com")
        for bad in ("0" * 64, self.csrf(bob)):
            response = self.post(alice, "/tasks/new", {"title": "Bad token"}, csrf=bad)
            self.assertEqual(response.status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 0)
        self.assertEqual(self.post(alice, "/tasks/new", {"title": "Good token"}).status_code, 303)

    def test_anonymous_forms_require_csrf_token(self):
        self.register(self.client(), "alice@example.com")
        client = self.client()
        client.get("/login")
        data = {"email": "alice@example.com", "password": PASSWORD}
        self.assertEqual(self.post(client, "/login", data, csrf=False).status_code, 400)
        self.assertEqual(self.post(client, "/login", data, csrf="f" * 64).status_code, 400)
        self.assertIsNone(self.session_token(client))
        fresh = self.client()  # no anonymous cookie at all
        self.assertEqual(fresh.post("/register", data={
            "email": "eve@example.com", "password": PASSWORD, "confirm_password": PASSWORD,
            "csrf_token": "f" * 64}).status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 1)


class TaskProtectionTests(AppTestCase):

    def test_task_content_is_encrypted_at_rest(self):
        client = self.new_user("alice@example.com")
        self.create_task(client, "Zanzibar launch plan", "Secret ingredient: saffron-9000")
        row = self.sql("SELECT title_enc, details_enc FROM tasks")[0]
        self.assertNotIn("Zanzibar", row["title_enc"])
        self.assertNotIn("saffron", row["details_enc"])
        raw = b"".join(p.read_bytes() for p in Path(self.tmp_dir).iterdir() if p.is_file())
        self.assertNotIn(b"Zanzibar", raw)
        self.assertNotIn(b"saffron-9000", raw)
        self.assertIn("Zanzibar launch plan", client.get("/tasks").get_data(as_text=True))

    def test_other_user_cannot_view_or_edit_a_task(self):
        alice = self.new_user("alice@example.com")
        bob = self.new_user("bob@example.com")
        public_id = self.create_task(alice, "Alice private task")
        before = tuple(self.sql("SELECT * FROM tasks")[0])
        self.assertEqual(bob.get(f"/tasks/{public_id}/edit").status_code, 404)
        response = self.post(bob, f"/tasks/{public_id}/edit", {"title": "Hijacked", "status": "done"})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(tuple(self.sql("SELECT * FROM tasks")[0]), before)
        self.assertEqual(alice.get(f"/tasks/{public_id}/edit").status_code, 200)

    def test_other_user_cannot_change_status_or_delete_a_task(self):
        alice = self.new_user("alice@example.com")
        bob = self.new_user("bob@example.com")
        public_id = self.create_task(alice, "Alice private task")
        self.assertEqual(self.post(bob, f"/tasks/{public_id}/status", {"status": "done"}).status_code, 404)
        self.assertEqual(self.post(bob, f"/tasks/{public_id}/delete").status_code, 404)
        self.assertEqual(self.scalar("SELECT status FROM tasks WHERE public_id = ?", (public_id,)), "pending")
        self.assertEqual(self.post(alice, f"/tasks/{public_id}/status", {"status": "done"}).status_code, 303)
        self.assertEqual(self.post(alice, f"/tasks/{public_id}/delete").status_code, 303)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 0)

    def test_unknown_or_malformed_public_id_returns_404(self):
        client = self.new_user("alice@example.com")
        for public_id in ("AAAAAAAAAAAAAAAAAAAAAA", "1", "..%2F..%2Fetc", "x" * 80):
            self.assertEqual(client.get(f"/tasks/{public_id}").status_code, 404, public_id)
            self.assertEqual(self.post(client, f"/tasks/{public_id}/delete").status_code, 404, public_id)

    def test_sql_injection_attempts_are_harmless(self):
        injection = "x' OR '1'='1"
        self.assertEqual(self.login(self.client(), injection, injection).status_code, 401)
        self.assertEqual(self.register(self.client(), injection).status_code, 400)

        client = self.new_user("alice@example.com")
        title = "Robert'); DROP TABLE tasks;--"
        public_id = self.create_task(client, title, "'; DELETE FROM users; --")
        self.assertIn(str(escape(title)), client.get(f"/tasks/{public_id}").get_data(as_text=True))
        self.assertEqual(client.get("/tasks?q=%27%20OR%201%3D1%20--").status_code, 200)
        self.assertEqual(client.get("/tasks?status=done%27%20OR%20%271%27%3D%271").status_code, 400)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 1)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 1)


class ValidationTests(unittest.TestCase):

    def test_validate_email(self):
        self.assertEqual(validate_email("  Alice@Example.COM "), ("alice@example.com", None))
        for bad in ("", "   ", "no-at-sign", "a@b", "a b@example.com", "a@exa mple.com",
                    "<script>@example.com", "a" * 250 + "@example.com", None, 42):
            email, error = validate_email(bad)
            self.assertEqual(email, "")
            self.assertTrue(error, bad)

    def test_validate_password(self):
        self.assertEqual(validate_password(PASSWORD), [])
        self.assertTrue(validate_password(""))
        self.assertTrue(validate_password(None))
        self.assertTrue(validate_password("Sh0rt!"))                 # too short
        self.assertTrue(validate_password("alllowercase!123"))       # no uppercase
        self.assertTrue(validate_password("ALLUPPERCASE!123"))       # no lowercase
        self.assertTrue(validate_password("NoDigitsHere!!!!"))       # no digit
        self.assertTrue(validate_password("NoSymbolsHere1234"))      # no symbol
        self.assertTrue(validate_password("Aa1!" * 40))              # too long

    def test_parse_task_form(self):
        data, errors = parse_task_form({"title": "  Buy milk\x00 ", "details": "2 litres\r\nsemi",
                                        "due_date": "2030-01-31", "status": "in_progress"})
        self.assertEqual(errors, {})
        self.assertEqual(data, {"title": "Buy milk", "details": "2 litres\nsemi",
                                "due_date": "2030-01-31", "status": "in_progress"})
        self.assertIn("title", parse_task_form({"title": "   "})[1])
        self.assertIn("title", parse_task_form({"title": "x" * (TITLE_MAX + 1)})[1])
        self.assertIn("details", parse_task_form({"title": "ok", "details": "x" * 5000})[1])
        self.assertIn("due_date", parse_task_form({"title": "ok", "due_date": "31/01/2030"})[1])
        self.assertIn("due_date", parse_task_form({"title": "ok", "due_date": "1500-01-01"})[1])
        self.assertIn("status", parse_task_form({"title": "ok", "status": "archived"})[1])
        self.assertEqual(parse_task_form({"title": "ok"})[0]["status"], "pending")


class AuditTests(AppTestCase):

    def test_sensitive_actions_are_audited_and_chain_verifies(self):
        client = self.new_user("alice@example.com")
        self.login(self.client(), "alice@example.com", "Wr0ng!Passw0rd#9")
        self.create_task(client, "Audited task")
        rows = self.sql("SELECT action, success, detail FROM audit_log ORDER BY id")
        actions = [(r["action"], r["success"]) for r in rows]
        for expected in (("register", 1), ("login", 1), ("login", 0), ("task_create", 1)):
            self.assertIn(expected, actions)
        blob = json.dumps([tuple(r) for r in rows])
        self.assertNotIn(PASSWORD, blob)
        self.assertNotIn("Audited task", blob)
        with closing(sqlite3.connect(self.db_path)) as conn:
            ok, count, bad_id = audit.verify_chain(conn)
        self.assertTrue(ok)
        self.assertEqual(count, len(rows))
        self.assertIsNone(bad_id)

    def test_audit_chain_detects_tampering(self):
        client = self.new_user("alice@example.com")
        self.create_task(client, "One more entry")  # entries: register, login, task_create
        self.sql("UPDATE audit_log SET detail = 'edited' WHERE id = 2")
        with closing(sqlite3.connect(self.db_path)) as conn:
            ok, _count, bad_id = audit.verify_chain(conn)
        self.assertFalse(ok)
        self.assertEqual(bad_id, 2)
        self.sql("DELETE FROM audit_log WHERE id = 2")  # removing an entry breaks the chain too
        with closing(sqlite3.connect(self.db_path)) as conn:
            ok, _count, bad_id = audit.verify_chain(conn)
        self.assertFalse(ok)
        self.assertEqual(bad_id, 3)

    def test_authorizer_denies_schema_changes_and_audit_edits(self):
        self.new_user("alice@example.com")
        db = Database(self.db_path)
        try:
            self.assertGreater(db.one("SELECT COUNT(*) AS n FROM audit_log")["n"], 0)
            for statement in ("UPDATE audit_log SET action = 'x'", "DELETE FROM audit_log",
                              "DROP TABLE tasks", "DELETE FROM users", "PRAGMA foreign_keys = OFF",
                              "CREATE TABLE evil (id INTEGER)", "SELECT name FROM sqlite_master",
                              "ATTACH DATABASE ':memory:' AS other"):
                with self.assertRaises(sqlite3.DatabaseError, msg=statement):
                    db.execute(statement)
        finally:
            db.close()
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 1)


class HeaderAndIntegrityTests(AppTestCase):

    def test_security_headers_are_set(self):
        self.assertEqual(app_module.CSP, EXPECTED_CSP)
        client = self.new_user("alice@example.com")
        for response in (self.client().get("/login"), client.get("/dashboard"), self.client().get("/nope")):
            headers = response.headers
            self.assertEqual(headers["Content-Security-Policy"], EXPECTED_CSP)
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertNotIn("Strict-Transport-Security", headers)  # HTTPS is off in tests

    def test_integrity_manifest_detects_modified_missing_and_new_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "templates").mkdir()
            (root / "app.py").write_text("print('original')\n", encoding="utf-8")
            (root / "templates" / "page.html").write_text("<p>hello</p>\n", encoding="utf-8")
            with mock.patch.object(integrity, "BASE_DIR", root), \
                    mock.patch.object(integrity, "MANIFEST_FILE", root / "integrity_manifest.json"):
                self.assertFalse(integrity.verify()[0])  # no manifest yet
                self.assertEqual(integrity.write_manifest(), 2)
                self.assertEqual(integrity.verify(), (True, {"modified": [], "missing": [], "unexpected": []}))

                (root / "app.py").write_bytes(b"print('original')\r\n")  # line endings only
                self.assertTrue(integrity.verify()[0])

                (root / "app.py").write_text("print('backdoor')\n", encoding="utf-8")
                (root / "templates" / "page.html").unlink()
                (root / "evil.py").write_text("pass\n", encoding="utf-8")
                ok, report = integrity.verify()
                self.assertFalse(ok)
                self.assertEqual(report, {"modified": ["app.py"], "missing": ["templates/page.html"],
                                          "unexpected": ["evil.py"]})


if __name__ == "__main__":
    unittest.main()
