"""Secure Task Manager: all routes and security controls (factory: create_app)."""
import re
import time
from datetime import date, datetime, timedelta
from functools import wraps
from types import SimpleNamespace

from flask import (Flask, abort, current_app, flash, g, jsonify, make_response, redirect,
                   render_template, request, url_for)
from flask import session as flash_session  # signed cookie, used ONLY for flash messages/notices
from markupsafe import Markup, escape
from werkzeug.exceptions import HTTPException

import audit
from audit import record
from config import load_config
from database import close_db, get_db, init_db
from security import (DETAILS_MAX, EMAIL_MAX, GENERIC_LOGIN_ERROR, PASSWORD_MAX, PASSWORD_MIN,
                      PASSWORD_RULES, STATUS_LABELS, STATUSES, TITLE_MAX, RateLimiter, TaskCipher,
                      constant_time_equals, hash_token, make_hasher, new_token, parse_task_form,
                      sign, validate_email, validate_password, verify_password)

SESSION_COOKIE = "stm_session"
ANON_CSRF_COOKIE = "stm_csrf"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "form-action 'self'; frame-ancestors 'none'")

SESSION_END_REASONS = {
    "idle": "You were inactive for a while, so we logged you out to keep your tasks private.",
    "expired": "Your session reached its maximum lifetime, or it is no longer valid.",
    "revoked": "This session was ended from your account, for example after a password change "
               "or a log-out on this account.",
}
TASK_SORTS = {
    "created": " ORDER BY created_at DESC, id DESC",
    "due": " ORDER BY due_date IS NULL, due_date ASC, id DESC",
}
ERROR_PAGES = {
    400: ("Bad request", "The request could not be understood or its security token was missing. "
                         "Go back, refresh the page and try again."),
    401: ("Log in required", "You need to log in to continue."),
    403: ("Not allowed", "You don't have permission to do that."),
    404: ("Page not found", "We couldn't find that page. It may have been removed, or the link is wrong."),
    405: ("Method not allowed", "That action isn't available at this address."),
    413: ("Request too large", "That request was bigger than the server accepts."),
    429: ("Too many requests", "You're going a little fast. Please wait a moment before trying again."),
    500: ("Something went wrong", "An unexpected error occurred on our side. Nothing was lost; please try again."),
    503: ("Service unavailable", "The service is temporarily unavailable. Please try again shortly."),
}
RETRYABLE = {429, 500, 502, 503, 504}
_PUBLIC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
_ICON_RE = re.compile(r"^[a-z0-9-]+$")


# =============================================================== small helpers

def now() -> int:
    return int(time.time())


def ext() -> SimpleNamespace:
    return current_app.extensions["stm"]


def wants_json() -> bool:
    """JSON is returned only when the client explicitly asks for it (fetch in app.js)."""
    if request.headers.get("X-Requested-With") == "fetch":
        return True
    accept = request.accept_mimetypes
    return accept["application/json"] > accept["text/html"]


def csrf_token() -> str:
    """CSRF token bound to the session token (logged in) or to the anonymous cookie."""
    secret = current_app.config["SECRET_KEY"]
    if g.get("session_token"):
        return sign(secret, "csrf", g.session_token)
    return sign(secret, "anon-csrf", g.get("anon_csrf") or "")


def limit(bucket: str, key: str | None = None) -> None:
    """Abort with 429 when the bucket is exhausted for this client."""
    max_hits, window = current_app.config["RATE_LIMITS"][bucket]
    allowed, retry_after = ext().limiter.hit(f"{bucket}:{key or request.remote_addr}", max_hits, window)
    if not allowed:
        g.retry_after = retry_after
        record("rate_limited", False, bucket)
        abort(429)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if wants_json():
                return jsonify(ok=False, error="auth_required", redirect=url_for("login")), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def icon(name: str, cls: str = "") -> Markup:
    if not _ICON_RE.match(name):
        return Markup("")
    return Markup(f'<svg class="icon {escape(cls)}" aria-hidden="true" focusable="false">'
                  f'<use href="#i-{name}"></use></svg>')


def send_reset_email(email: str, link: str) -> None:
    """Pluggable delivery. Set app.config["RESET_EMAIL_SENDER"] = callable(email, link)
    to send through SMTP. The default (development) prints the link to the console."""
    sender = current_app.config.get("RESET_EMAIL_SENDER")
    if sender is not None:
        sender(email, link)
        return
    print("\n" + "=" * 72)
    print(f"[DEV] Password reset requested for {email}")
    print(f"[DEV] Open this link within 15 minutes:\n{link}")
    print("=" * 72 + "\n", flush=True)


# ================================================================== sessions

def create_session(user_id: int) -> str:
    token = new_token()
    ts = now()
    get_db().execute(
        "INSERT INTO sessions (user_id, token_hash, created_at, last_seen, expires_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, hash_token(token), ts, ts, ts + current_app.config["SESSION_ABSOLUTE_SECONDS"]),
    )
    return token


def revoke_sessions(user_id: int, reason: str, keep_session_id: int | None = None) -> None:
    get_db().execute(
        "UPDATE sessions SET revoked = 1, revoked_reason = ? WHERE user_id = ? AND revoked = 0 AND id != ?",
        (reason, user_id, keep_session_id if keep_session_id is not None else -1),
    )


def _load_session():
    """Resolve the session cookie. Returns a response when the session is dead."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    db = get_db()
    ts = now()
    row = db.one("SELECT * FROM sessions WHERE token_hash = ?", (hash_token(token),)) if len(token) <= 128 else None
    user = None
    reason = None
    if row is None:
        reason = "expired"  # unknown/forged cookie: same generic code
    elif row["revoked"]:
        reason = row["revoked_reason"] if row["revoked_reason"] in ("idle", "expired") else "revoked"
    elif row["expires_at"] <= ts:
        reason = "expired"
    elif row["last_seen"] + current_app.config["SESSION_IDLE_SECONDS"] <= ts:
        reason = "idle"
    else:
        user = db.one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
        if user is None or user["state"] != "active":
            reason = "revoked"

    if reason is None:
        db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (ts, row["id"]))
        g.user, g.session, g.session_token = user, row, token
        return None

    # Dead session: revoke it, clear the cookie, send the user to the alert page.
    if row is not None and not row["revoked"]:
        db.execute("UPDATE sessions SET revoked = 1, revoked_reason = ? WHERE id = ?", (reason, row["id"]))
    g.clear_session_cookie = True
    record("session_expired", False, f"reason={reason}", user_id=row["user_id"] if row else None)
    flash_session["ended"] = [reason, ts]  # signed + whitelisted + short-lived, not a query param
    if request.endpoint == "session_expired":
        return None
    if wants_json():
        return jsonify(ok=False, error="session_expired", redirect=url_for("session_expired")), 401
    return redirect(url_for("session_expired"), 303)


# ===================================================================== tasks

def task_view(row) -> dict:
    cipher = ext().cipher
    today = date.today()
    due = row["due_date"]
    is_open = row["status"] != "done"
    return {
        "public_id": row["public_id"],
        "title": cipher.decrypt(row["title_enc"]),
        "details": cipher.decrypt(row["details_enc"]),
        "status": row["status"],
        "status_label": STATUS_LABELS[row["status"]],
        "due_date": due,
        "overdue": bool(due and is_open and due < today.isoformat()),
        "due_soon": bool(due and is_open
                         and today.isoformat() <= due <= (today + timedelta(days=7)).isoformat()),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def get_owned_task(public_id: str):
    """Ownership check: another user's task gives exactly the same 404 as a missing one."""
    if not _PUBLIC_ID_RE.match(public_id or ""):
        abort(404)
    row = get_db().one("SELECT * FROM tasks WHERE user_id = ? AND public_id = ?", (g.user["id"], public_id))
    if row is None:
        abort(404)
    return row


def task_counts(user_id: int) -> dict:
    counts = {status: 0 for status in STATUSES}
    for row in get_db().all("SELECT status, COUNT(*) AS n FROM tasks WHERE user_id = ? GROUP BY status", (user_id,)):
        counts[row["status"]] = row["n"]
    counts["all"] = sum(counts[s] for s in STATUSES)
    return counts


def _view_status() -> str:
    value = request.form.get("view_status", "all")
    return value if value in STATUSES else "all"


def _return_target(public_id: str | None = None) -> str:
    """Where a non-JS form post goes back to. Values are whitelisted, never a free URL."""
    target = request.form.get("return_to", "")
    if target == "detail" and public_id:
        return url_for("task_detail", public_id=public_id)
    if target == "dashboard":
        return url_for("dashboard")
    view = _view_status()
    return url_for("tasks", status=view) if view != "all" else url_for("tasks")


# =================================================================== factory

def create_app(overrides: dict | None = None) -> Flask:
    config = load_config(overrides)
    app = Flask(__name__)
    app.config.update(config)
    app.config.update(
        SESSION_COOKIE_NAME="stm_flash",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(config["HTTPS"]),
    )
    app.secret_key = config["SECRET_KEY"]

    init_db(config["DATABASE"])
    hasher = make_hasher(config)
    app.extensions["stm"] = SimpleNamespace(
        cipher=TaskCipher(config["FERNET_KEY"]),
        hasher=hasher,
        limiter=RateLimiter(),
        dummy_hash=hasher.hash("timing-equalisation-only"),
    )
    app.teardown_appcontext(close_db)

    app.jinja_env.globals.update(icon=icon, csrf_token=csrf_token)
    app.jinja_env.filters["dt"] = lambda ts: datetime.fromtimestamp(ts).strftime("%d %b %Y, %H:%M") if ts else "Never"
    app.jinja_env.filters["day"] = lambda iso: date.fromisoformat(iso).strftime("%d %b %Y") if iso else "No due date"

    _register_hooks(app)
    _register_errors(app)
    _register_auth_routes(app)
    _register_task_routes(app)
    return app


# ===================================================================== hooks

def _register_hooks(app: Flask) -> None:

    @app.context_processor
    def inject_globals():
        return {
            "current_user": g.get("user"),
            "limits": {"title": TITLE_MAX, "details": DETAILS_MAX, "email": EMAIL_MAX,
                       "password_min": PASSWORD_MIN, "password_max": PASSWORD_MAX},
            "password_rules": PASSWORD_RULES,
            "status_labels": STATUS_LABELS,
        }

    @app.before_request
    def security_gate():
        g.user = g.session = g.session_token = None
        if request.endpoint == "static":
            return None

        dead = _load_session()
        if dead is not None:
            return dead

        if g.user is None:
            anon = request.cookies.get(ANON_CSRF_COOKIE, "")
            if not 20 <= len(anon) <= 100:
                anon = new_token()
                g.set_anon_csrf = True
            g.anon_csrf = anon

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            limit("write")
            sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
            if not sent or not constant_time_equals(sent, csrf_token()):
                record("csrf_failure", False, request.endpoint or "unknown")
                abort(400)
        return None

    @app.after_request
    def security_headers(response):
        secure = bool(current_app.config["HTTPS"])
        if g.get("clear_session_cookie"):
            response.delete_cookie(SESSION_COOKIE, path="/")
        if g.get("set_anon_csrf"):
            response.set_cookie(ANON_CSRF_COOKIE, g.anon_csrf, httponly=True, secure=secure,
                                samesite="Strict", path="/")
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-cache" if request.endpoint == "static" else "no-store"
        if secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


# ==================================================================== errors

def _retry_url() -> str:
    """A safe GET to offer on error pages. A failed POST is never replayed automatically."""
    if request.method == "GET":
        return request.full_path.rstrip("?")
    rule = request.url_rule
    if rule is not None and "GET" in (rule.methods or ()):
        return request.path
    return url_for("dashboard") if g.get("user") else url_for("index")


def render_error(code: int):
    title, message = ERROR_PAGES.get(code, ERROR_PAGES[500])
    retry_after = g.get("retry_after") if code == 429 else None
    if wants_json():
        response = jsonify(ok=False, error=title, message=message, retry_after=retry_after)
    else:
        response = make_response(render_template(
            "error.html", code=code, title=title, message=message,
            can_retry=code in RETRYABLE, retry_url=_retry_url(), retry_after=retry_after))
    response.status_code = code
    if retry_after:
        response.headers["Retry-After"] = str(retry_after)
    return response


def _register_errors(app: Flask) -> None:

    @app.errorhandler(HTTPException)
    def http_error(error):
        return render_error(error.code or 500)

    @app.errorhandler(Exception)
    def unhandled_error(error):
        # The traceback goes to the server log only, never to the client.
        app.logger.error("Unhandled error on %s %s", request.method, request.path, exc_info=error)
        return render_error(500)


# ============================================================== auth routes

def _register_auth_routes(app: Flask) -> None:

    def _set_session_cookie(response, token):
        response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=bool(app.config["HTTPS"]),
                            samesite="Lax", path="/", max_age=app.config["SESSION_ABSOLUTE_SECONDS"])
        response.delete_cookie(ANON_CSRF_COOKIE, path="/")
        return response

    @app.get("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return render_template("welcome.html")

    # ------------------------------------------------------------- register
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("register.html", email="", errors={})

        limit("register")
        email_raw = request.form.get("email", "")[:EMAIL_MAX + 1]
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        errors = {}
        email, email_error = validate_email(email_raw)
        if email_error:
            errors["email"] = email_error
        unmet = validate_password(password)
        if unmet:
            errors["password"] = unmet
        if not confirm:
            errors["confirm_password"] = "Type the password again to confirm it."
        elif confirm != password:
            errors["confirm_password"] = "The two passwords don't match."
        if errors:
            record("register", False, "validation", user_id=None)
            # The e-mail is kept; passwords are never sent back to the browser.
            return render_template("register.html", email=email_raw.strip()[:EMAIL_MAX], errors=errors), 400

        db = get_db()
        password_hash = ext().hasher.hash(password)  # always hashed: same timing either way
        if db.one("SELECT id FROM users WHERE email = ?", (email,)) is None:
            cursor = db.execute(
                "INSERT INTO users (email, password_hash, created_at, password_changed_at) VALUES (?, ?, ?, ?)",
                (email, password_hash, now(), now()))
            record("register", True, user_id=cursor.lastrowid)
        else:
            record("register_duplicate", False, user_id=None)
        # Identical response for a new and an already-registered e-mail (no enumeration).
        flash("Thanks! If this e-mail wasn't registered yet, your account is ready. You can log in now.", "success")
        return redirect(url_for("login"), 303)

    # ---------------------------------------------------------------- login
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html", email="", error=None)

        limit("login")
        email_raw = request.form.get("email", "")[:EMAIL_MAX + 1]
        password = request.form.get("password", "")
        email, email_error = validate_email(email_raw)

        db = get_db()
        user = db.one("SELECT * FROM users WHERE email = ?", (email,)) if not email_error else None
        ts = now()
        locked = bool(user and user["locked_until"] and user["locked_until"] > ts)
        # A hash is always verified (a dummy one for unknown e-mails) to keep timing uniform.
        password_ok = verify_password(ext().hasher, user["password_hash"] if user else ext().dummy_hash,
                                      password[:PASSWORD_MAX + 1])

        if user and not locked and password_ok and user["state"] == "active":
            db.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
                       (ts, user["id"]))
            token = create_session(user["id"])  # fresh token: no session fixation
            record("login", True, user_id=user["id"])
            flash("Welcome back!", "success")
            return _set_session_cookie(redirect(url_for("dashboard"), 303), token)

        if user and not locked:
            failures = user["failed_logins"] + 1
            if failures >= app.config["LOCKOUT_THRESHOLD"]:
                db.execute("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
                           (ts + app.config["LOCKOUT_SECONDS"], user["id"]))
                record("account_locked", False, user_id=user["id"])
            else:
                db.execute("UPDATE users SET failed_logins = ? WHERE id = ?", (failures, user["id"]))
        record("login", False, "locked" if locked else "bad_credentials", user_id=user["id"] if user else None)
        # One generic message for: unknown e-mail, wrong password, locked account.
        return render_template("login.html", email=email_raw.strip()[:EMAIL_MAX], error=GENERIC_LOGIN_ERROR), 401

    # --------------------------------------------------------------- logout
    @app.get("/logout/confirm")
    @login_required
    def logout_confirm():
        return render_template("logout_confirm.html")

    @app.post("/logout")
    @login_required
    def logout():
        get_db().execute("UPDATE sessions SET revoked = 1, revoked_reason = 'logout' WHERE id = ?",
                         (g.session["id"],))
        record("logout", True)
        flash("You have been logged out.", "success")
        response = redirect(url_for("index"), 303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    # ------------------------------------------------------ session expired
    @app.get("/session-expired")
    def session_expired():
        if g.user:
            return redirect(url_for("dashboard"))
        reason = None
        notice = flash_session.pop("ended", None)
        if (isinstance(notice, list) and len(notice) == 2 and notice[0] in SESSION_END_REASONS
                and isinstance(notice[1], int) and now() - notice[1] <= 120):
            reason = notice[0]
        return render_template("session_expired.html", reason=reason,
                               reason_text=SESSION_END_REASONS.get(reason))

    # -------------------------------------------------------------- account
    def _account_page(errors=None, status=200):
        db = get_db()
        ts = now()
        active_sessions = db.one(
            "SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND revoked = 0 AND expires_at > ? AND last_seen > ?",
            (g.user["id"], ts, ts - app.config["SESSION_IDLE_SECONDS"]))["n"]
        return render_template("account.html", errors=errors or {}, active_sessions=active_sessions,
                               activity=audit.recent_for_user(g.user["id"], 10)), status

    @app.get("/account")
    @login_required
    def account():
        return _account_page()

    @app.post("/account/password")
    @login_required
    def account_password():
        limit("password_change", key=f"user-{g.user['id']}")
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")

        errors = {}
        if not verify_password(ext().hasher, g.user["password_hash"], current[:PASSWORD_MAX + 1]):
            errors["current_password"] = "Your current password is not correct."
        unmet = validate_password(new)
        if unmet:
            errors["new_password"] = unmet
        elif new == current:
            errors["new_password"] = ["Choose a password different from the current one."]
        if confirm != new:
            errors["confirm_password"] = "The two passwords don't match."
        if errors:
            record("password_change", False, "validation")
            return _account_page(errors, 400)

        db = get_db()
        with db.transaction():
            db.execute("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
                       (ext().hasher.hash(new), now(), g.user["id"]))
            revoke_sessions(g.user["id"], "password_change", keep_session_id=g.session["id"])
            db.execute("UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0", (g.user["id"],))
        record("password_change", True)
        flash("Password changed. Your other sessions were logged out.", "success")
        return redirect(url_for("account"), 303)

    # ------------------------------------------------------- password reset
    @app.route("/password/forgot", methods=["GET", "POST"])
    def password_forgot():
        if request.method == "GET":
            return render_template("forgot.html", sent=False, email="", error=None)

        limit("forgot")
        email_raw = request.form.get("email", "")[:EMAIL_MAX + 1]
        email, email_error = validate_email(email_raw)
        if email_error:  # format check only: says nothing about whether an account exists
            return render_template("forgot.html", sent=False, email=email_raw.strip()[:EMAIL_MAX],
                                   error=email_error), 400

        db = get_db()
        max_hits, window = app.config["RATE_LIMITS"]["forgot_email"]
        within_email_limit, _ = ext().limiter.hit(f"forgot_email:{hash_token(email)}", max_hits, window)
        user = db.one("SELECT id, state FROM users WHERE email = ?", (email,))
        if within_email_limit and user and user["state"] == "active":
            token = new_token()
            ts = now()
            with db.transaction():
                db.execute("UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0", (user["id"],))
                db.execute(
                    "INSERT INTO password_resets (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                    (hash_token(token), user["id"], ts, ts + app.config["RESET_TOKEN_TTL_SECONDS"]))
            try:
                send_reset_email(email, url_for("password_reset", token=token, _external=True))
                record("password_reset_email", True, user_id=user["id"])
            except Exception:  # delivery problems must not change the response
                app.logger.exception("Could not deliver the password reset message")
                record("password_reset_email", False, "delivery_failed", user_id=user["id"])
        record("password_reset_request", True, user_id=None)
        # ALWAYS the same answer, whether or not the account exists.
        return render_template("forgot.html", sent=True, email="", error=None)

    def _find_valid_reset(token: str):
        if not _TOKEN_RE.match(token or ""):
            return None
        token_hash = hash_token(token)
        row = get_db().one("SELECT * FROM password_resets WHERE token_hash = ?", (token_hash,))
        if row is None or not constant_time_equals(row["token_hash"], token_hash):
            return None
        if row["used"] or row["expires_at"] <= now():
            return None
        return row

    @app.route("/password/reset/<token>", methods=["GET", "POST"])
    def password_reset(token):
        limit("reset")
        reset = _find_valid_reset(token)
        if reset is None:
            record("password_reset", False, "invalid_or_expired_token", user_id=None)
            return render_template("reset_invalid.html"), 400
        if request.method == "GET":
            return render_template("reset.html", token=token, errors={})

        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        errors = {}
        unmet = validate_password(new)
        if unmet:
            errors["new_password"] = unmet
        if confirm != new:
            errors["confirm_password"] = "The two passwords don't match."
        if errors:
            record("password_reset", False, "validation", user_id=reset["user_id"])
            return render_template("reset.html", token=token, errors=errors), 400

        db = get_db()
        with db.transaction():
            claimed = db.execute("UPDATE password_resets SET used = 1 WHERE id = ? AND used = 0", (reset["id"],))
            if claimed.rowcount != 1:  # lost a race: the token was used a moment ago
                abort(400)
            db.execute(
                "UPDATE users SET password_hash = ?, password_changed_at = ?, failed_logins = 0,"
                " locked_until = NULL WHERE id = ?",
                (ext().hasher.hash(new), now(), reset["user_id"]))
            revoke_sessions(reset["user_id"], "password_reset")
            db.execute("UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0", (reset["user_id"],))
        record("password_reset", True, user_id=reset["user_id"])
        flash("Your password was reset. Log in with your new password.", "success")
        response = redirect(url_for("login"), 303)
        if request.cookies.get(SESSION_COOKIE):
            response.delete_cookie(SESSION_COOKIE, path="/")
        return response


# ============================================================== task routes

def _register_task_routes(app: Flask) -> None:

    def _task_json(message: str, row=None, removed: bool = False, redirect_to: str | None = None):
        payload = {"ok": True, "message": message, "removed": removed, "counts": task_counts(g.user["id"])}
        if row is not None and not removed:
            payload["html"] = render_template("partials/_task_card.html", task=task_view(row),
                                              view_status=_view_status())
        if redirect_to:
            payload["redirect"] = redirect_to
        return jsonify(payload)

    # ------------------------------------------------------------ dashboard
    @app.get("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        user_id = g.user["id"]
        counts = task_counts(user_id)
        today = date.today().isoformat()
        soon = (date.today() + timedelta(days=7)).isoformat()
        overdue = db.all(
            "SELECT * FROM tasks WHERE user_id = ? AND status != 'done' AND due_date IS NOT NULL AND due_date < ?"
            " ORDER BY due_date ASC LIMIT 5", (user_id, today))
        due_soon = db.all(
            "SELECT * FROM tasks WHERE user_id = ? AND status != 'done' AND due_date IS NOT NULL"
            " AND due_date >= ? AND due_date <= ? ORDER BY due_date ASC LIMIT 5", (user_id, today, soon))
        recent = db.all("SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 5", (user_id,))
        hour = datetime.now().hour
        greeting = "Good morning" if hour < 12 else "Good afternoon" if hour < 18 else "Good evening"
        return render_template(
            "dashboard.html", greeting=greeting, name=g.user["email"].split("@")[0], counts=counts,
            percent=round(100 * counts["done"] / counts["all"]) if counts["all"] else 0,
            overdue=[task_view(r) for r in overdue], due_soon=[task_view(r) for r in due_soon],
            recent=[task_view(r) for r in recent], activity=audit.recent_for_user(user_id, 5))

    # ----------------------------------------------------------- task list
    @app.get("/tasks")
    @login_required
    def tasks():
        status = request.args.get("status", "all")
        sort = request.args.get("sort", "created")
        if status not in ("all",) + STATUSES or sort not in TASK_SORTS:
            abort(400)  # whitelist: anything else never reaches SQL
        query = request.args.get("q", "").strip()[:100]

        sql, params = "SELECT * FROM tasks WHERE user_id = ?", [g.user["id"]]
        if status != "all":
            sql += " AND status = ?"
            params.append(status)
        row_limit = app.config["TASK_ROW_LIMIT"]
        rows = get_db().all(sql + TASK_SORTS[sort] + " LIMIT ?", params + [row_limit])
        items = [task_view(r) for r in rows]
        if query:
            # Title/details are encrypted at rest, so search runs here, after decryption,
            # on this user's own rows only. It can never be done in SQL.
            needle = query.lower()
            items = [t for t in items if needle in t["title"].lower() or needle in t["details"].lower()]
        return render_template("tasks.html", tasks=items, status=status, sort=sort, q=query,
                               counts=task_counts(g.user["id"]), truncated=len(rows) >= row_limit)

    # ---------------------------------------------------------- create task
    @app.route("/tasks/new", methods=["GET", "POST"])
    @login_required
    def task_new():
        if request.method == "GET":
            return render_template("task_form.html", mode="new", errors={},
                                   task={"title": "", "details": "", "due_date": "", "status": "pending"})
        data, errors = parse_task_form(request.form)
        if errors:
            return render_template("task_form.html", mode="new", errors=errors, task=data), 400
        cipher = ext().cipher
        public_id = new_token()[:22]
        ts = now()
        get_db().execute(
            "INSERT INTO tasks (public_id, user_id, title_enc, details_enc, status, due_date, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (public_id, g.user["id"], cipher.encrypt(data["title"]), cipher.encrypt(data["details"]),
             data["status"], data["due_date"], ts, ts))
        record("task_create", True)
        flash("Task created.", "success")
        return redirect(url_for("task_created", public_id=public_id), 303)

    @app.get("/tasks/<public_id>/created")
    @login_required
    def task_created(public_id):
        return render_template("task_created.html", task=task_view(get_owned_task(public_id)))

    # --------------------------------------------------------- task details
    @app.get("/tasks/<public_id>")
    @login_required
    def task_detail(public_id):
        return render_template("task_detail.html", task=task_view(get_owned_task(public_id)))

    @app.route("/tasks/<public_id>/edit", methods=["GET", "POST"])
    @login_required
    def task_edit(public_id):
        row = get_owned_task(public_id)
        if request.method == "GET":
            view = task_view(row)
            view["due_date"] = view["due_date"] or ""
            return render_template("task_form.html", mode="edit", errors={}, task=view)
        data, errors = parse_task_form(request.form)
        if errors:
            data["public_id"] = public_id
            return render_template("task_form.html", mode="edit", errors=errors, task=data), 400
        cipher = ext().cipher
        get_db().execute(
            "UPDATE tasks SET title_enc = ?, details_enc = ?, status = ?, due_date = ?, updated_at = ?"
            " WHERE user_id = ? AND public_id = ?",
            (cipher.encrypt(data["title"]), cipher.encrypt(data["details"]), data["status"], data["due_date"],
             now(), g.user["id"], public_id))
        record("task_update", True)
        flash("Task saved.", "success")
        return redirect(url_for("task_detail", public_id=public_id), 303)

    # ------------------------------------------------------- status / delete
    @app.post("/tasks/<public_id>/status")
    @login_required
    def task_status(public_id):
        get_owned_task(public_id)
        status = request.form.get("status", "")
        if status not in STATUSES:
            abort(400)
        db = get_db()
        db.execute("UPDATE tasks SET status = ?, updated_at = ? WHERE user_id = ? AND public_id = ?",
                   (status, now(), g.user["id"], public_id))
        record("task_status", True, f"status={status}")
        message = {"pending": "Task moved back to Pending.", "in_progress": "Task marked In progress.",
                   "done": "Task completed. Nice work!"}[status]
        if wants_json():
            view = _view_status()
            return _task_json(message, row=get_owned_task(public_id), removed=view != "all" and view != status)
        flash(message, "success")
        return redirect(_return_target(public_id), 303)

    @app.post("/tasks/<public_id>/delete")
    @login_required
    def task_delete(public_id):
        get_owned_task(public_id)
        get_db().execute("DELETE FROM tasks WHERE user_id = ? AND public_id = ?", (g.user["id"], public_id))
        record("task_delete", True)
        if wants_json():
            return _task_json("Task deleted.", removed=True, redirect_to=url_for("tasks"))
        flash("Task deleted.", "success")
        target = _return_target()  # the task is gone: never go back to its detail page
        return redirect(target, 303)

    @app.post("/tasks/clear-completed")
    @login_required
    def tasks_clear_completed():
        cursor = get_db().execute("DELETE FROM tasks WHERE user_id = ? AND status = 'done'", (g.user["id"],))
        deleted = cursor.rowcount
        record("task_clear_completed", True, f"count={deleted}")
        message = (f"Cleared {deleted} completed task{'s' if deleted != 1 else ''}."
                   if deleted else "There were no completed tasks to clear.")
        if wants_json():
            return _task_json(message, removed=True)
        flash(message, "success")
        return redirect(url_for("tasks", status="done"), 303)
