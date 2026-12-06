"""Tests for the 17 screens: dashboard, task views, session expiry, password reset,
logout confirmation, register/login error states, JSON branches and CSP hygiene.

Run from the project root:  python -m unittest discover -s tests -v
"""
import hashlib
import re
import sys
import unittest
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import (NEW_PASSWORD, PASSWORD, ROOT, AppTestCase, app_module, extract_csrf,  # noqa: E402
                     normalise)

from security import GENERIC_LOGIN_ERROR  # noqa: E402

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "form-action 'self'; frame-ancestors 'none'")
MISSING_ID = "AAAAAAAAAAAAAAAAAAAAAA"


def text(response) -> str:
    return response.get_data(as_text=True)


# ------------------------------------------------------------------ dashboard

class DashboardTests(AppTestCase):

    def test_dashboard_shows_only_the_current_users_tasks(self):
        alice = self.new_user("alice@example.com")
        bob = self.new_user("bob@example.com")
        yesterday = (date.today() - timedelta(days=1)).isoformat()
        tomorrow = (date.today() + timedelta(days=1)).isoformat()
        self.create_task(alice, "Alpha overdue item", due_date=yesterday)
        self.create_task(alice, "Alpha soon item", due_date=tomorrow, status="in_progress")
        self.create_task(alice, "Alpha finished item", status="done")
        self.create_task(bob, "Bravo only item")

        alice_page, bob_page = text(alice.get("/dashboard")), text(bob.get("/dashboard"))
        for title in ("Alpha overdue item", "Alpha soon item", "Alpha finished item"):
            self.assertIn(title, alice_page)
            self.assertNotIn(title, bob_page)
        self.assertIn("Bravo only item", bob_page)
        self.assertNotIn("Bravo only item", alice_page)

    def test_dashboard_counts_are_per_user(self):
        alice = self.new_user("alice@example.com")
        bob = self.new_user("bob@example.com")
        self.create_task(alice, "A1")
        self.create_task(alice, "A2", status="in_progress")
        self.create_task(alice, "A3", status="done")
        bob_task = self.create_task(bob, "B1")
        with self.app.test_request_context():
            self.assertEqual(app_module.task_counts(self.user_id("alice@example.com")),
                             {"pending": 1, "in_progress": 1, "done": 1, "all": 3})
            self.assertEqual(app_module.task_counts(self.user_id("bob@example.com")),
                             {"pending": 1, "in_progress": 0, "done": 0, "all": 1})
        # The JSON branch reports the same per-user numbers.
        payload = self.post(bob, f"/tasks/{bob_task}/status", {"status": "done"}, as_json=True).get_json()
        self.assertEqual(payload["counts"], {"pending": 0, "in_progress": 0, "done": 1, "all": 1})

    def test_login_lands_on_dashboard_and_index_redirects_when_logged_in(self):
        client = self.client()
        self.register(client, "alice@example.com")
        self.assertRedirects(self.login(client, "alice@example.com"), "/dashboard")
        self.assertRedirects(client.get("/"), "/dashboard")
        self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_dashboard_activity_shows_only_own_audit_events(self):
        alice = self.new_user("alice@example.com")
        self.new_user("bob@example.com")
        with self.app.test_request_context():
            import audit
            events = audit.recent_for_user(self.user_id("alice@example.com"), 50)
        alice_rows = self.scalar("SELECT COUNT(*) FROM audit_log WHERE user_id = ?",
                                 (self.user_id("alice@example.com"),))
        self.assertEqual(len(events), alice_rows)
        self.assertEqual(alice.get("/dashboard").status_code, 200)


# ----------------------------------------------------------------- task views

class TaskViewTests(AppTestCase):

    def setUp(self):
        super().setUp()
        self.alice = self.new_user("alice@example.com")
        self.bob = self.new_user("bob@example.com")

    def test_detail_and_created_pages_are_owner_only(self):
        public_id = self.create_task(self.alice, "Alice confidential task", "line one\nline two")
        for path in (f"/tasks/{public_id}", f"/tasks/{public_id}/created"):
            own = self.alice.get(path)
            self.assertEqual(own.status_code, 200, path)
            self.assertIn("Alice confidential task", text(own))
            other = self.bob.get(path)
            self.assertEqual(other.status_code, 404, path)
            self.assertNotIn("Alice confidential task", text(other))
        # Someone else's task is indistinguishable from a task that does not exist.
        self.assertEqual(normalise(text(self.bob.get(f"/tasks/{public_id}")), public_id),
                         normalise(text(self.bob.get(f"/tasks/{MISSING_ID}")), MISSING_ID))

    def test_create_task_redirects_to_success_confirmation(self):
        response = self.post(self.alice, "/tasks/new", {"title": "Ship the release", "due_date": "2031-05-04"})
        self.assertEqual(response.status_code, 303)
        self.assertRegex(response.headers["Location"], r"/tasks/[A-Za-z0-9_-]+/created$")
        page = text(self.alice.get(response.headers["Location"]))
        self.assertIn("Task created", page)
        self.assertIn("Ship the release", page)

    def test_create_task_validation_errors_are_inline(self):
        response = self.post(self.alice, "/tasks/new", {"title": "", "due_date": "not-a-date"})
        self.assertEqual(response.status_code, 400)
        page = text(response)
        self.assertIn('aria-invalid="true"', page)
        self.assertIn("field__error", page)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 0)

    def test_status_filters_show_only_matching_own_tasks(self):
        self.create_task(self.alice, "Alice pending one")
        self.create_task(self.alice, "Alice progress one", status="in_progress")
        self.create_task(self.alice, "Alice done one", status="done")
        self.create_task(self.bob, "Bob done one", status="done")

        expected = {"pending": "Alice pending one", "in_progress": "Alice progress one", "done": "Alice done one"}
        for status, title in expected.items():
            page = text(self.alice.get(f"/tasks?status={status}"))
            self.assertIn(title, page)
            for other in set(expected.values()) - {title}:
                self.assertNotIn(other, page, status)
            self.assertNotIn("Bob done one", page)
        everything = text(self.alice.get("/tasks"))
        for title in expected.values():
            self.assertIn(title, everything)
        self.assertNotIn("Bob done one", everything)

        bob_progress = self.bob.get("/tasks?status=in_progress")
        self.assertEqual(bob_progress.status_code, 200)
        self.assertNotIn("Alice progress one", text(bob_progress))
        self.assertIn("Nothing in progress", text(bob_progress))

    def test_status_and_sort_parameters_are_whitelisted(self):
        self.create_task(self.alice, "Whitelist task")
        for query in ("status=archived", "status=", "status=DONE", "status=done;DROP TABLE tasks",
                      "status=pending' OR '1'='1", "sort=title", "sort=created_at DESC; --",
                      "status=done&sort=evil"):
            self.assertEqual(self.alice.get(f"/tasks?{query}").status_code, 400, query)
        for query in ("status=all", "status=pending", "status=in_progress", "status=done",
                      "sort=due", "sort=created", "status=done&sort=due&q=x"):
            self.assertEqual(self.alice.get(f"/tasks?{query}").status_code, 200, query)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 1)

    def test_search_runs_after_decryption_on_own_tasks_only(self):
        self.create_task(self.alice, "Quarterly Zebra report", "remember the mango budget")
        self.create_task(self.alice, "Unrelated chore")
        self.create_task(self.bob, "Bob zebra secret")
        for query in ("zebra", "ZEBRA", "mango"):
            page = text(self.alice.get(f"/tasks?q={query}"))
            self.assertIn("Quarterly Zebra report", page, query)
            self.assertNotIn("Unrelated chore", page, query)
            self.assertNotIn("Bob zebra secret", page, query)
        self.assertNotIn("Quarterly Zebra report", text(self.alice.get("/tasks?q=nomatchatall")))
        self.assertNotIn("Quarterly Zebra report", text(self.bob.get("/tasks?q=zebra")))

    def test_reopen_and_mark_done_actions(self):
        public_id = self.create_task(self.alice, "Cycle me", status="in_progress")
        done = self.post(self.alice, f"/tasks/{public_id}/status", {"status": "done", "view_status": "in_progress"})
        self.assertRedirects(done, "/tasks?status=in_progress")
        self.assertEqual(self.scalar("SELECT status FROM tasks"), "done")
        reopened = self.post(self.alice, f"/tasks/{public_id}/status", {"status": "pending", "view_status": "done"})
        self.assertRedirects(reopened, "/tasks?status=done")
        self.assertEqual(self.scalar("SELECT status FROM tasks"), "pending")
        self.assertEqual(self.post(self.alice, f"/tasks/{public_id}/status", {"status": "archived"}).status_code, 400)
        # return_to is a whitelist, never a free URL (no open redirect).
        evil = self.post(self.alice, f"/tasks/{public_id}/status",
                         {"status": "done", "return_to": "https://evil.example/"})
        self.assertRedirects(evil, "/tasks")

    def test_clear_completed_only_deletes_own_completed_tasks(self):
        self.create_task(self.alice, "Alice done", status="done")
        self.create_task(self.alice, "Alice done too", status="done")
        self.create_task(self.alice, "Alice pending")
        self.create_task(self.bob, "Bob done", status="done")
        response = self.post(self.alice, "/tasks/clear-completed")
        self.assertRedirects(response, "/tasks?status=done")
        alice_id, bob_id = self.user_id("alice@example.com"), self.user_id("bob@example.com")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks WHERE user_id = ?", (alice_id,)), 1)
        self.assertEqual(self.scalar("SELECT status FROM tasks WHERE user_id = ?", (alice_id,)), "pending")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks WHERE user_id = ? AND status = 'done'", (bob_id,)), 1)
        self.assertEqual(self.scalar(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'task_clear_completed' AND user_id = ?", (alice_id,)), 1)

    def test_json_branches_return_ok_counts_and_card_html(self):
        public_id = self.create_task(self.alice, "Ajax task")
        self.create_task(self.alice, "Second task", status="done")

        started = self.post(self.alice, f"/tasks/{public_id}/status", {"status": "in_progress"}, as_json=True)
        self.assertEqual(started.status_code, 200)
        self.assertEqual(started.mimetype, "application/json")
        payload = started.get_json()
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["removed"])
        self.assertEqual(payload["counts"], {"pending": 0, "in_progress": 1, "done": 1, "all": 2})
        self.assertIn("data-task-card", payload["html"])
        self.assertIn("Ajax task", payload["html"])

        # In a filtered tab the card leaves the list once its status no longer matches.
        finished = self.post(self.alice, f"/tasks/{public_id}/status",
                             {"status": "done", "view_status": "in_progress"}, as_json=True).get_json()
        self.assertTrue(finished["ok"] and finished["removed"])
        self.assertNotIn("html", finished)

        deleted = self.post(self.alice, f"/tasks/{public_id}/delete", as_json=True).get_json()
        self.assertTrue(deleted["ok"] and deleted["removed"])
        self.assertEqual(deleted["counts"]["all"], 1)
        self.assertTrue(deleted["redirect"].endswith("/tasks"))

        cleared = self.post(self.alice, "/tasks/clear-completed", as_json=True).get_json()
        self.assertTrue(cleared["ok"])
        self.assertEqual(cleared["counts"], {"pending": 0, "in_progress": 0, "done": 0, "all": 0})

    def test_json_branches_enforce_ownership_validation_and_csrf(self):
        public_id = self.create_task(self.alice, "Not yours")
        for path, data in ((f"/tasks/{public_id}/status", {"status": "done"}),
                           (f"/tasks/{public_id}/delete", {})):
            response = self.post(self.bob, path, data, as_json=True)
            self.assertEqual(response.status_code, 404, path)
            self.assertFalse(response.get_json()["ok"])
            self.assertNotIn("Not yours", text(response))
        self.assertEqual(self.post(self.alice, f"/tasks/{public_id}/status", {"status": "bogus"},
                                   as_json=True).status_code, 400)
        no_csrf = self.post(self.alice, f"/tasks/{public_id}/delete", csrf=False, as_json=True)
        self.assertEqual(no_csrf.status_code, 400)
        self.assertFalse(no_csrf.get_json()["ok"])
        self.assertEqual(self.scalar("SELECT status FROM tasks"), "pending")
        # The CSRF token is also accepted from the X-CSRF-Token header (same check).
        via_header = self.post(self.alice, f"/tasks/{public_id}/status", {"status": "done"}, csrf=False,
                               as_json=True, headers={"X-CSRF-Token": self.csrf(self.alice)})
        self.assertEqual(via_header.status_code, 200)
        # An anonymous fetch gets a JSON 401 pointing at the login page.
        anonymous = self.client()
        response = self.post(anonymous, f"/tasks/{public_id}/delete", as_json=True)
        self.assertEqual(response.status_code, 401)
        self.assertTrue(response.get_json()["redirect"].endswith("/login"))


# ------------------------------------------------------------ session expired

class SessionExpiredTests(AppTestCase):

    def _dead_session_flow(self, client, expected_text):
        response = client.get("/dashboard")
        self.assertRedirects(response, "/session-expired", codes=(303,))
        self.assertSessionCookieCleared(response)
        self.assertIsNone(self.session_token(client))
        page = client.get("/session-expired")
        self.assertEqual(page.status_code, 200)
        self.assertIn(expected_text, text(page))
        self.assertIn("/login", text(page))
        # The notice is one-shot and the next protected request goes to the normal login.
        self.assertNotIn(expected_text, text(client.get("/session-expired")))
        self.assertRedirects(client.get("/dashboard"), "/login")

    def test_idle_expired_session_redirects_to_alert_page(self):
        client = self.new_user("alice@example.com")
        self.sql("UPDATE sessions SET last_seen = last_seen - ?", (self.app.config["SESSION_IDLE_SECONDS"] + 1,))
        self._dead_session_flow(client, "inactive for a while")
        self.assertEqual(self.scalar("SELECT revoked FROM sessions"), 1)
        self.assertEqual(self.scalar(
            "SELECT detail FROM audit_log WHERE action = 'session_expired'"), "reason=idle")

    def test_absolute_expired_session_redirects_to_alert_page(self):
        client = self.new_user("alice@example.com")
        self.sql("UPDATE sessions SET expires_at = 1")
        self._dead_session_flow(client, "maximum lifetime")

    def test_revoked_session_redirects_to_alert_page(self):
        client = self.new_user("alice@example.com")
        self.sql("UPDATE sessions SET revoked = 1, revoked_reason = 'password_change'")
        self._dead_session_flow(client, "ended from your account")

    def test_invalid_cookie_redirects_to_alert_page(self):
        for forged in ("not-a-real-session-token", "x" * 500, "'; DROP TABLE sessions;--"):
            client = self.client()
            client.set_cookie("stm_session", forged)
            response = client.get("/tasks")
            self.assertRedirects(response, "/session-expired", codes=(303,))
            self.assertSessionCookieCleared(response)
        self.assertGreaterEqual(self.scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'session_expired'"), 3)

    def test_no_cookie_goes_to_normal_login(self):
        response = self.client().get("/dashboard")
        self.assertRedirects(response, "/login", codes=(302,))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'session_expired'"), 0)

    def test_reason_cannot_be_spoofed_with_a_query_parameter(self):
        client = self.client()
        for query in ("?reason=idle", "?reason=revoked", "?ended=idle", "?reason=<b>pwned</b>"):
            page = client.get("/session-expired" + query)
            self.assertEqual(page.status_code, 200)
            body = text(page)
            for reason_text in app_module.SESSION_END_REASONS.values():
                self.assertNotIn(reason_text, body)
            self.assertNotIn("<b>pwned</b>", body)

    def test_dead_session_on_post_and_fetch_requests(self):
        client = self.new_user("alice@example.com")
        public_id = self.create_task(client, "Still here")
        csrf = self.csrf(client)
        token = self.session_token(client)
        self.sql("UPDATE sessions SET revoked = 1, revoked_reason = 'logout'")

        response = client.post(f"/tasks/{public_id}/delete", data={"csrf_token": csrf}, headers={
            "Accept": "application/json", "X-Requested-With": "fetch"})
        self.assertEqual(response.status_code, 401)
        payload = response.get_json()
        self.assertEqual(payload["error"], "session_expired")
        self.assertTrue(payload["redirect"].endswith("/session-expired"))
        self.assertSessionCookieCleared(response)

        replay = self.client()
        replay.set_cookie("stm_session", token)
        plain = replay.post(f"/tasks/{public_id}/delete", data={"csrf_token": csrf})
        self.assertRedirects(plain, "/session-expired", codes=(303,))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM tasks"), 1)  # nothing was deleted

    def test_logged_in_user_is_sent_away_from_alert_page(self):
        client = self.new_user("alice@example.com")
        self.assertRedirects(client.get("/session-expired"), "/dashboard")


# ------------------------------------------------------------- password reset

class PasswordResetTests(AppTestCase):

    EMAIL = "alice@example.com"

    def setUp(self):
        super().setUp()
        self.register(self.client(), self.EMAIL)

    def _request_reset(self, email=None, client=None):
        return self.post(client or self.client(), "/password/forgot", {"email": email or self.EMAIL})

    def _link(self, index=-1) -> str:
        email, link = self.mails[index]
        self.assertEqual(email, self.EMAIL)
        return "/" + link.split("/", 3)[3]  # strip scheme + host

    def _reset(self, link, new=NEW_PASSWORD, confirm=None, client=None, csrf=True):
        client = client or self.client()
        client.get(link)
        return self.post(client, link, {"new_password": new,
                                        "confirm_password": new if confirm is None else confirm}, csrf=csrf)

    def test_response_is_generic_for_known_and_unknown_email(self):
        known = self._request_reset()
        unknown = self._request_reset("nobody@example.com")
        self.assertEqual(known.status_code, 200)
        self.assertEqual(unknown.status_code, 200)
        self.assertEqual(normalise(text(known)), normalise(text(unknown)))
        self.assertNotIn(self.EMAIL, text(known))
        self.assertEqual(len(self.mails), 1)  # only the real account gets a message
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM password_resets"), 1)
        # A malformed address is a format error only (says nothing about accounts).
        self.assertEqual(self._request_reset("not-an-email").status_code, 400)

    def test_token_is_256_bit_and_stored_only_as_hash(self):
        self._request_reset()
        token = self._link().rsplit("/", 1)[1]
        self.assertGreaterEqual(len(token), 43)  # 32 random bytes, url-safe base64
        row = self.sql("SELECT * FROM password_resets")[0]
        self.assertEqual(row["token_hash"], hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token, [str(value) for value in tuple(row)])
        self.assertEqual(row["expires_at"] - row["created_at"], 15 * 60)
        self.assertEqual(row["used"], 0)
        audit_blob = " ".join(str(v) for r in self.sql("SELECT * FROM audit_log") for v in tuple(r))
        self.assertNotIn(token, audit_blob)

    def test_successful_reset_changes_password_and_token_is_single_use(self):
        self._request_reset()
        link = self._link()
        self.assertEqual(self.client().get(link).status_code, 200)
        response = self._reset(link)
        self.assertRedirects(response, "/login", codes=(303,))
        self.assertEqual(self.scalar("SELECT used FROM password_resets"), 1)
        self.assertTrue(self.scalar("SELECT password_hash FROM users").startswith("$argon2id$"))
        self.assertEqual(self.login(self.client(), self.EMAIL, PASSWORD).status_code, 401)
        self.assertEqual(self.login(self.client(), self.EMAIL, NEW_PASSWORD).status_code, 303)
        # Second use of the same link fails, for GET and for POST.
        self.assertEqual(self.client().get(link).status_code, 400)
        again = self._reset(link, "Third!Passw0rd#33")
        self.assertEqual(again.status_code, 400)
        self.assertEqual(self.login(self.client(), self.EMAIL, "Third!Passw0rd#33").status_code, 401)
        self.assertEqual(self.scalar(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'password_reset' AND success = 1"), 1)

    def test_expired_token_is_rejected(self):
        self._request_reset()
        link = self._link()
        self.sql("UPDATE password_resets SET expires_at = ?", (1,))
        page = self.client().get(link)
        self.assertEqual(page.status_code, 400)
        self.assertIn("/password/forgot", text(page))  # friendly link to request a new one
        self.assertEqual(self._reset(link).status_code, 400)
        self.assertEqual(self.login(self.client(), self.EMAIL, PASSWORD).status_code, 303)

    def test_unknown_or_malformed_token_is_rejected(self):
        for token in ("A" * 43, "short", "x" * 300, "..%2F..%2Fetc%2Fpasswd-aaaaaaaaaaaaaaaaaaaa"):
            self.assertIn(self.client().get(f"/password/reset/{token}").status_code, (400, 404), token)

    def test_new_request_invalidates_older_token(self):
        self._request_reset()
        self._request_reset()
        self.assertEqual(len(self.mails), 2)
        old_link, new_link = self._link(0), self._link(1)
        self.assertNotEqual(old_link, new_link)
        self.assertEqual(self.client().get(old_link).status_code, 400)
        self.assertEqual(self._reset(old_link).status_code, 400)
        self.assertEqual(self.client().get(new_link).status_code, 200)
        self.assertRedirects(self._reset(new_link), "/login")

    def test_reset_revokes_all_sessions_of_the_user(self):
        first, second = self.client(), self.client()
        self.login(first, self.EMAIL)
        self.login(second, self.EMAIL)
        self.assertEqual(first.get("/dashboard").status_code, 200)
        self._request_reset()
        self._reset(self._link())
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM sessions WHERE revoked = 0"), 0)
        for client in (first, second):
            self.assertRedirects(client.get("/dashboard"), "/session-expired")

    def test_weak_or_mismatched_password_is_rejected(self):
        self._request_reset()
        link = self._link()
        weak = self._reset(link, "weak")
        self.assertEqual(weak.status_code, 400)
        self.assertIn("field__error", text(weak))
        mismatch = self._reset(link, NEW_PASSWORD, confirm=NEW_PASSWORD + "x")
        self.assertEqual(mismatch.status_code, 400)
        self.assertNotIn(NEW_PASSWORD, text(mismatch))  # passwords are never echoed
        self.assertEqual(self.scalar("SELECT used FROM password_resets"), 0)  # token still usable
        self.assertEqual(self.login(self.client(), self.EMAIL, PASSWORD).status_code, 303)
        self.assertRedirects(self._reset(link), "/login")

    def test_reset_clears_lockout_counters(self):
        self.sql("UPDATE users SET failed_logins = 4, locked_until = strftime('%s','now') + 900")
        self.assertEqual(self.login(self.client(), self.EMAIL, PASSWORD).status_code, 401)  # locked
        self._request_reset()
        self._reset(self._link())
        row = self.sql("SELECT failed_logins, locked_until FROM users")[0]
        self.assertEqual((row["failed_logins"], row["locked_until"]), (0, None))
        self.assertEqual(self.login(self.client(), self.EMAIL, NEW_PASSWORD).status_code, 303)

    def test_reset_forms_require_csrf(self):
        self.assertEqual(self.post(self.client(), "/password/forgot", {"email": self.EMAIL},
                                   csrf=False).status_code, 400)
        self.assertEqual(self.mails, [])
        self._request_reset()
        link = self._link()
        self.assertEqual(self._reset(link, csrf=False).status_code, 400)
        self.assertEqual(self._reset(link, csrf="0" * 64).status_code, 400)
        self.assertEqual(self.login(self.client(), self.EMAIL, PASSWORD).status_code, 303)

    def test_reset_page_csrf_token_from_html_works(self):
        self._request_reset()
        link = self._link()
        client = self.client()
        token = extract_csrf(text(client.get(link)))
        response = client.post(link, data={"csrf_token": token, "new_password": NEW_PASSWORD,
                                           "confirm_password": NEW_PASSWORD})
        self.assertRedirects(response, "/login")


class PasswordResetRateLimitTests(AppTestCase):
    config = {"RATE_LIMITS": {"forgot": (4, 900), "forgot_email": (2, 900)}}

    def test_per_email_limit_is_silent_and_per_ip_limit_is_429(self):
        self.register(self.client(), "alice@example.com")
        bodies = []
        for _ in range(3):  # third one exceeds the per-e-mail limit: same page, no message
            response = self.post(self.client(), "/password/forgot", {"email": "alice@example.com"})
            self.assertEqual(response.status_code, 200)
            bodies.append(normalise(text(response)))
        self.assertEqual(len(set(bodies)), 1)
        self.assertEqual(len(self.mails), 2)
        self.assertEqual(self.post(self.client(), "/password/forgot", {"email": "x@example.com"}).status_code, 200)
        limited = self.post(self.client(), "/password/forgot", {"email": "y@example.com"})
        self.assertEqual(limited.status_code, 429)
        self.assertIn("Retry-After", limited.headers)


# --------------------------------------------------------------------- logout

class LogoutTests(AppTestCase):

    def test_logout_confirmation_requires_login(self):
        self.assertRedirects(self.client().get("/logout/confirm"), "/login")

    def test_logout_confirmation_page_posts_to_logout_with_csrf(self):
        client = self.new_user("alice@example.com")
        page = client.get("/logout/confirm")
        self.assertEqual(page.status_code, 200)
        body = text(page)
        self.assertIn('action="/logout"', body)
        self.assertEqual(extract_csrf(body), self.csrf(client))
        self.assertIn("Stay logged in", body)
        self.assertEqual(client.get("/dashboard").status_code, 200)  # viewing it does not log out

    def test_post_logout_without_csrf_is_rejected(self):
        client = self.new_user("alice@example.com")
        self.assertEqual(self.post(client, "/logout", csrf=False).status_code, 400)
        self.assertEqual(self.post(client, "/logout", csrf="0" * 64).status_code, 400)
        self.assertEqual(client.get("/dashboard").status_code, 200)
        self.assertEqual(self.scalar("SELECT revoked FROM sessions"), 0)

    def test_get_logout_is_not_allowed(self):
        client = self.new_user("alice@example.com")
        self.assertEqual(client.get("/logout").status_code, 405)
        self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_logout_lands_on_welcome_with_confirmation(self):
        client = self.new_user("alice@example.com")
        response = self.post(client, "/logout")
        self.assertRedirects(response, "/", codes=(303,))
        self.assertIsNone(self.session_token(client))
        welcome = client.get("/")
        self.assertEqual(welcome.status_code, 200)
        self.assertIn("You have been logged out", text(welcome))
        self.assertRedirects(client.get("/dashboard"), "/login")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'logout'"), 1)


# ------------------------------------------------- register / login error UI

class RegisterErrorTests(AppTestCase):

    def test_validation_errors_are_inline_and_email_is_retained(self):
        client = self.client()
        response = self.register(client, "kept.address@example", "weakpw-zz", confirm="different-yy")
        self.assertEqual(response.status_code, 400)
        body = text(response)
        self.assertGreaterEqual(body.count('aria-invalid="true"'), 3)  # e-mail, password, confirm
        self.assertIn("field__error", body)
        self.assertIn("field--invalid", body)
        self.assertIn('value="kept.address@example"', body)
        self.assertNotIn("weakpw-zz", body)      # passwords are never echoed
        self.assertNotIn("different-yy", body)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 0)

    def test_each_field_reports_its_own_error(self):
        cases = (
            ({"email": "bad", "password": PASSWORD, "confirm_password": PASSWORD}, "valid e-mail"),
            ({"email": "a@example.com", "password": "short", "confirm_password": "short"}, "Password needs"),
            ({"email": "a@example.com", "password": PASSWORD, "confirm_password": PASSWORD + "x"}, "match"),
        )
        for data, expected in cases:
            response = self.post(self.client(), "/register", data)
            self.assertEqual(response.status_code, 400, data)
            self.assertIn(expected, text(response).replace("&#39;", "'"), data)

    def test_no_enumeration_between_existing_and_new_email(self):
        self.register(self.client(), "existing@example.com")
        # Validation failure: identical page whether or not the address is registered.
        weak_existing = self.register(self.client(), "existing@example.com", "weak")
        weak_fresh = self.register(self.client(), "brandnew@example.com", "weak")
        self.assertEqual(weak_existing.status_code, 400)
        self.assertEqual(weak_fresh.status_code, 400)
        self.assertEqual(normalise(text(weak_existing), "existing@example.com"),
                         normalise(text(weak_fresh), "brandnew@example.com"))
        # Valid submission: identical redirect and message; never "already registered".
        dup_client, new_client = self.client(), self.client()
        duplicate = self.register(dup_client, "existing@example.com")
        fresh = self.register(new_client, "brandnew@example.com")
        self.assertEqual((duplicate.status_code, duplicate.headers["Location"]),
                         (fresh.status_code, fresh.headers["Location"]))
        dup_page, new_page = text(dup_client.get("/login")), text(new_client.get("/login"))
        self.assertEqual(normalise(dup_page), normalise(new_page))
        self.assertNotIn("already", dup_page.lower())


class LoginErrorTests(AppTestCase):
    config = {"LOCKOUT_THRESHOLD": 2}

    def test_error_state_keeps_email_and_never_echoes_password(self):
        self.register(self.client(), "alice@example.com")
        response = self.login(self.client(), "alice@example.com", "Wr0ng!Secret#77")
        self.assertEqual(response.status_code, 401)
        body = text(response)
        self.assertIn(GENERIC_LOGIN_ERROR, body)
        self.assertGreaterEqual(body.count('aria-invalid="true"'), 2)  # both inputs highlighted
        self.assertIn('value="alice@example.com"', body)
        self.assertNotIn("Wr0ng!Secret#77", body)
        self.assertIn("/password/forgot", body)
        self.assertNotRegex(body.lower(), r"attempts? (remaining|left)")

    def test_locked_unknown_and_wrong_password_look_identical(self):
        self.register(self.client(), "alice@example.com")
        self.register(self.client(), "carol@example.com")
        for _ in range(2):
            self.login(self.client(), "alice@example.com", "Wr0ng!Secret#77")  # locks alice
        self.assertIsNotNone(self.scalar("SELECT locked_until FROM users WHERE email = 'alice@example.com'"))
        locked = self.login(self.client(), "alice@example.com", PASSWORD)
        wrong = self.login(self.client(), "carol@example.com", "Wr0ng!Secret#77")
        unknown = self.login(self.client(), "nobody@example.com", "Wr0ng!Secret#77")
        self.assertEqual({locked.status_code, wrong.status_code, unknown.status_code}, {401})
        pages = {normalise(text(locked), "alice@example.com"), normalise(text(wrong), "carol@example.com"),
                 normalise(text(unknown), "nobody@example.com")}
        self.assertEqual(len(pages), 1)


class RetryPageTests(AppTestCase):
    config = {"RATE_LIMITS": {"login": (1, 60)}}

    def test_429_page_has_retry_after_header_and_countdown_hook(self):
        client = self.client()
        self.login(client, "alice@example.com", "x")
        limited = self.login(client, "alice@example.com", "x")
        self.assertEqual(limited.status_code, 429)
        seconds = limited.headers["Retry-After"]
        self.assertGreaterEqual(int(seconds), 1)
        body = text(limited)
        self.assertIn(f'data-retry-after="{seconds}"', body)
        self.assertIn('href="/login"', body)  # retry replays the safe GET, never the POST
        self.assertEqual(limited.headers["Content-Security-Policy"], CSP)
        as_json = self.post(client, "/login", {"email": "a@example.com", "password": "x"}, as_json=True)
        self.assertEqual(as_json.status_code, 429)
        self.assertFalse(as_json.get_json()["ok"])
        self.assertGreaterEqual(as_json.get_json()["retry_after"], 1)

    def test_error_pages_offer_retry_only_for_retryable_errors(self):
        client = self.client()
        not_found = client.get("/definitely-not-here")
        self.assertEqual(not_found.status_code, 404)
        self.assertNotIn("data-retry-after", text(not_found))


# ------------------------------------------------------------ CSRF on new POSTs

class NewPostRoutesCsrfTests(AppTestCase):

    def test_every_post_route_rejects_missing_and_invalid_csrf(self):
        self.register(self.client(), "reset@example.com")
        self.post(self.client(), "/password/forgot", {"email": "reset@example.com"})
        reset_path = "/" + self.mails[-1][1].split("/", 3)[3]

        client = self.new_user("alice@example.com")
        public_id = self.create_task(client, "Guarded task", status="done")
        logged_in_routes = {
            "/logout": {},
            "/tasks/new": {"title": "x"},
            f"/tasks/{public_id}/edit": {"title": "x", "status": "pending"},
            f"/tasks/{public_id}/status": {"status": "pending"},
            f"/tasks/{public_id}/delete": {},
            "/tasks/clear-completed": {},
            "/account/password": {"current_password": PASSWORD, "new_password": NEW_PASSWORD,
                                  "confirm_password": NEW_PASSWORD},
        }
        for path, data in logged_in_routes.items():
            self.assertEqual(self.post(client, path, data, csrf=False).status_code, 400, path)
            self.assertEqual(self.post(client, path, data, csrf="0" * 64).status_code, 400, path)

        anonymous = self.client()
        anonymous.get("/login")
        anonymous_routes = {
            "/login": {"email": "alice@example.com", "password": PASSWORD},
            "/register": {"email": "new@example.com", "password": PASSWORD, "confirm_password": PASSWORD},
            "/password/forgot": {"email": "alice@example.com"},
            reset_path: {"new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD},
        }
        for path, data in anonymous_routes.items():
            self.assertEqual(self.post(anonymous, path, data, csrf=False).status_code, 400, path)
            self.assertEqual(self.post(anonymous, path, data, csrf="0" * 64).status_code, 400, path)

        # Nothing changed.
        self.assertEqual(self.scalar("SELECT status FROM tasks"), "done")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM users"), 2)
        self.assertEqual(client.get("/dashboard").status_code, 200)
        self.assertGreaterEqual(self.scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'csrf_failure'"), 22)


# ---------------------------------------------------------------- CSP hygiene

class CspTests(AppTestCase):

    def test_csp_header_is_unchanged_on_every_screen(self):
        self.assertEqual(app_module.CSP, CSP)
        client = self.new_user("alice@example.com")
        public_id = self.create_task(client, "CSP task")
        logged_in = ("/dashboard", "/tasks", "/tasks?status=in_progress", "/tasks?status=done", "/tasks/new",
                     f"/tasks/{public_id}", f"/tasks/{public_id}/created", f"/tasks/{public_id}/edit",
                     "/account", "/logout/confirm", "/tasks?status=bogus", "/missing-page")
        public = ("/", "/login", "/register", "/password/forgot", "/session-expired",
                  "/password/reset/" + "A" * 43, "/missing-page", "/static/style.css", "/static/app.js")
        for http, paths in ((client, logged_in), (self.client(), public)):
            for path in paths:
                response = http.get(path)
                self.assertLess(response.status_code, 500, path)
                self.assertEqual(response.headers.get("Content-Security-Policy"), CSP, path)
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff", path)
                response.close()

    def test_rendered_pages_contain_no_inline_script_style_or_handlers(self):
        client = self.new_user("alice@example.com")
        public_id = self.create_task(client, "Rendered task", "details")
        pages = [client.get(p) for p in ("/dashboard", "/tasks", "/tasks/new", f"/tasks/{public_id}",
                                         f"/tasks/{public_id}/created", "/account", "/logout/confirm")]
        anonymous = self.client()
        pages += [anonymous.get(p) for p in ("/", "/login", "/register", "/password/forgot",
                                             "/session-expired", "/nope")]
        for response in pages:
            problems = find_inline_violations(text(response))
            self.assertEqual(problems, [], response.request.path)


_INLINE_PATTERNS = {
    "inline <script> (no src)": re.compile(r"<script(?![^>]*\ssrc\s*=)[^>]*>", re.I),
    "<style> block": re.compile(r"<style[\s>]", re.I),
    "style= attribute": re.compile(r"<[^<>]*\sstyle\s*=", re.I),
    "inline event handler": re.compile(r"<[^<>]*\son[a-z]+\s*=\s*[\"']", re.I),
    "javascript: URL": re.compile(r"javascript\s*:", re.I),
    "external URL in href/src/action": re.compile(
        r"\s(?:href|src|action|srcset|poster|data)\s*=\s*[\"']?\s*(?:https?:)?//", re.I),
    "CSS @import or external url()": re.compile(r"@import|url\(\s*[\"']?\s*(?:https?:)?//", re.I),
}


def find_inline_violations(markup: str) -> list[str]:
    problems = []
    for name, pattern in _INLINE_PATTERNS.items():
        for match in pattern.finditer(markup):
            line = markup.count("\n", 0, match.start()) + 1
            problems.append(f"{name} at line {line}: {match.group(0)[:80]!r}")
    return problems


class TemplateScanTests(unittest.TestCase):
    """Static scan: nothing in templates/ or static/ may need a looser CSP."""

    def test_templates_have_no_inline_script_style_or_event_handlers(self):
        templates = sorted((ROOT / "templates").rglob("*.html"))
        self.assertGreater(len(templates), 15, "templates are missing")
        problems = []
        for path in templates:
            source = path.read_text(encoding="utf-8")
            # Jinja comments are not sent to the browser.
            source = re.sub(r"\{#.*?#\}", lambda m: "\n" * m.group(0).count("\n"), source, flags=re.S)
            problems += [f"{path.relative_to(ROOT)}: {p}" for p in find_inline_violations(source)]
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_static_assets_load_nothing_from_other_origins(self):
        static = ROOT / "static"
        for name in ("style.css", "app.js", "theme.js"):
            self.assertTrue((static / name).is_file(), f"static/{name} is missing")
        external = re.compile(r"@import|url\(\s*[\"']?\s*(?:https?:)?//", re.I)
        for path in static.rglob("*.css"):
            self.assertIsNone(external.search(path.read_text(encoding="utf-8")), path.name)
        loaders = re.compile(r"\beval\s*\(|new\s+Function\s*\(|document\.write\s*\(|"
                             r"[\"'](?:https?:)?//(?!www\.w3\.org)", re.I)
        for path in static.rglob("*.js"):
            match = loaders.search(path.read_text(encoding="utf-8"))
            self.assertIsNone(match, f"{path.name}: {match.group(0) if match else ''}")


if __name__ == "__main__":
    unittest.main()
