# Secure Task Manager

A security-hardened task manager built with Flask 3, SQLite, Jinja2 and plain CSS/JS (no build step).
Tasks are encrypted at rest, sessions live on the server, every sensitive action is written to a
hash-chained audit log, and the whole interface runs under a strict Content-Security-Policy.

> **Read [`WHAT_IS_NOT_DONE.md`](WHAT_IS_NOT_DONE.md) first.** It lists everything that was left out,
> done differently from the prompt, or not tested.

## Run it in VS Code

You need **Python 3.10 or newer** (https://www.python.org/downloads/ — on Windows tick *"Add python.exe to PATH"*)
and the **Python extension** for VS Code (VS Code offers to install it when you open the folder).

1. **Open the folder**: VS Code → *File → Open Folder…* → choose `SECURE_TASK_MANAGER` (the folder that contains `run.py`).
2. **Open a terminal**: *Terminal → New Terminal*.
3. **Create the virtual environment and install the 3 dependencies** (one time only):

   Windows (PowerShell):
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   macOS / Linux:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
   If PowerShell refuses to run `Activate.ps1`, run
   `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, then repeat the activate line.
   When VS Code asks *"We noticed a new environment… select it for the workspace?"* answer **Yes**.
4. **Start the app**: press **F5** and pick **"Run app (HTTP, simplest)"**
   (or in the terminal: Windows `$env:HTTPS="0"; python run.py`, macOS/Linux `HTTPS=0 python run.py`).
5. **Open** http://127.0.0.1:5050 in your browser, click *Create account*, then log in.
6. **Stop** with `Ctrl+C` in the terminal (or the red square in the debug bar).

The first start creates `.env` (random secret keys) and `data/taskmanager.db` automatically.

### HTTPS mode

`python run.py` without `HTTPS=0` (or the launch configuration *"Run app (HTTPS, self-signed certificate)"*)
serves https://127.0.0.1:5050 with a throw-away self-signed certificate. The browser shows a warning once:
choose *Advanced → Proceed*. In HTTPS mode cookies get the `Secure` flag and HSTS is sent.

### Run the tests

```bash
python -m unittest discover -s tests -v
```
or F5 → **"Run all tests"**, or the *Testing* panel (flask icon) in VS Code.
There are **80 tests**: 29 in `tests/test_security.py` (core security model) and
51 in `tests/test_screens.py` (the 17 screens).

### Forgot-password in development

There is no mail server. When you use *Forgot your password?*, the reset link is **printed in the terminal
where the app runs** (look for the `[DEV]` block). Copy it into the browser within 15 minutes.

To send real e-mail later, give the app a sender function, for example in `run.py`:

```python
import smtplib
from email.message import EmailMessage

def smtp_sender(email, link):
    message = EmailMessage()
    message["Subject"] = "Reset your Secure Task Manager password"
    message["From"] = "no-reply@example.com"
    message["To"] = email
    message.set_content(f"Use this link within 15 minutes:\n{link}")
    with smtplib.SMTP_SSL("smtp.example.com") as smtp:
        smtp.login("user", "password-from-environment")
        smtp.send_message(message)

app = create_app({"RESET_EMAIL_SENDER": smtp_sender})
```

## Screens

| # | Screen | Route | Template |
|---|---|---|---|
| 1 | Welcome | `GET /` | `welcome.html` |
| 1 | Login | `GET/POST /login` | `login.html` |
| 2 | Register | `GET/POST /register` | `register.html` |
| 3 | Dashboard | `GET /dashboard` | `dashboard.html` |
| 4 | My Tasks | `GET /tasks` | `tasks.html` + `partials/_task_card.html` |
| 5 | Create Task | `GET/POST /tasks/new` | `task_form.html` |
| 6 | Account | `GET /account`, `POST /account/password` | `account.html` |
| 7 | Task details | `GET /tasks/<public_id>` | `task_detail.html` |
| 8 | My Tasks, in progress | `GET /tasks?status=in_progress` | `tasks.html` |
| 9 | My Tasks, completed (+ clear completed) | `GET /tasks?status=done`, `POST /tasks/clear-completed` | `tasks.html` |
| 10 | Session expired, security alert | `GET /session-expired` | `session_expired.html` |
| 11 | Retry | error pages + toasts | `error.html`, `static/app.js` |
| 12 | Network error, inline toast | task actions via `fetch` | `partials/_toast.html`, `static/app.js` |
| 13 | Task created, success confirmation | `GET /tasks/<public_id>/created` | `task_created.html` |
| 14 | Password reset | `GET/POST /password/forgot`, `GET/POST /password/reset/<token>` | `forgot.html`, `reset.html`, `reset_invalid.html` |
| 15 | Log out, confirmation | `GET /logout/confirm`, `POST /logout` | `logout_confirm.html` + dialog in `base_app.html` |
| 16 | Register, validation errors | `POST /register` (HTTP 400) | `register.html` |
| 17 | Login, error state | `POST /login` (HTTP 401) | `login.html` |

Other routes: `GET/POST /tasks/<public_id>/edit`, `POST /tasks/<public_id>/status`, `POST /tasks/<public_id>/delete`.

## Project structure

| Path | Role |
|---|---|
| `run.py` | Starts the server (HTTPS by default, `HTTPS=0` for HTTP), checks source integrity |
| `app.py` | All routes and request-level security controls, factory `create_app` |
| `security.py` | Validation, Argon2id hashing, tokens, Fernet encryption, rate limiter |
| `database.py` | SQLite access: least-privilege authorizer + query timeout |
| `schema.sql` | Tables (`CREATE TABLE IF NOT EXISTS`, safe on an existing database) |
| `audit.py` | Hash-chained audit log |
| `integrity.py`, `integrity_manifest.json` | SHA-256 manifest of the source files |
| `config.py` | Settings; secrets from `.env` (generated on first run) |
| `manage.py` | `init-db`, `integrity-update`, `integrity-check`, `audit-verify`, `cleanup` |
| `templates/` | `base.html` → `base_public.html` (welcome/auth) and `base_app.html` (app shell); pages; `partials/` |
| `static/` | `style.css` (design system, light + dark), `app.js`, `theme.js`, `favicon.svg` |
| `tests/` | `test_security.py`, `test_screens.py`, `helpers.py` |
| `.vscode/` | Ready-made run/test configurations |
| `data/` | The SQLite database (created at first run, not committed) |

## Database

| Table | Content |
|---|---|
| `users` | e-mail, Argon2id hash, state, failed-login counter, lock time |
| `sessions` | SHA-256 **hash** of the session token, last seen, absolute expiry, revoked flag |
| `tasks` | random `public_id`, owner, **encrypted** title and details, status, due date |
| `audit_log` | time, user, action, result, IP, `prev_hash`, `entry_hash` (append-only) |
| `password_resets` | SHA-256 **hash** of the reset token, user, created, expires (15 min), used |

The web application's connection may only touch these five tables, with per-table operations
(`audit_log` is insert/read only). Everything else, such as `DROP`, `ALTER`, `ATTACH` or `PRAGMA`,
is refused by the SQLite authorizer in `database.py`.

## How password reset works

1. `POST /password/forgot` always answers "If that account exists, we've sent reset instructions",
   for known and unknown addresses alike. It is rate limited per IP and per e-mail.
2. For a real account a random 256-bit token is created. Only its SHA-256 hash is stored, with a
   15-minute expiry; older unused tokens of that user are invalidated.
3. `send_reset_email()` delivers the link (console in development, see above).
4. `/password/reset/<token>` checks the token (hash lookup, constant-time compare, not expired, not used),
   applies `validate_password`, stores the new Argon2id hash, marks the token used, **revokes every
   session** of the user, clears the lockout counters, writes the audit entry and redirects to login.

## Security controls → where they live (traceability)

| Control | Implementation | Tests |
|---|---|---|
| Argon2id password hashing | `security.make_hasher`, `app.register`, `account_password`, `password_reset` | `test_security` |
| Generic login error, no enumeration | `GENERIC_LOGIN_ERROR`, `app.login`, `app.register`, `app.password_forgot` | `test_security`, `test_screens` |
| Login lockout (never revealed) | `app.login` (`failed_logins`, `locked_until`) | `test_security` |
| Rate limiting per IP (+ per e-mail for resets) | `security.RateLimiter`, `app.limit` | both |
| Body-size limit | `MAX_CONTENT_LENGTH` in `config.py` | `test_security` |
| Server-side sessions, hashed token, idle + absolute expiry | `app.create_session`, `app._load_session` | both |
| Session revocation (logout, password change, reset) | `app.logout`, `app.revoke_sessions` | both |
| Session-expired alert with signed, whitelisted reason | `app._load_session`, `app.session_expired` | `test_screens` |
| CSRF token on every state-changing request | `security_gate` hook, `csrf_token()` | both |
| Encryption at rest of task title/details | `security.TaskCipher` | `test_security` |
| Ownership check on every task query (`user_id` AND `public_id`) | `app.get_owned_task` and each task query | both |
| Parameterised SQL + least-privilege authorizer + query timeout | `database.py` | `test_security` |
| Strict input validation | `validate_email`, `validate_password`, `parse_task_form`, whitelists for `status`/`sort` | both |
| Hash-chained audit log | `audit.record`, `audit.verify_chain` | `test_security` |
| Strict CSP + security headers, no inline script/style | `security_headers` hook, template-scan test | both |
| Source integrity manifest | `integrity.py`, `manage.py integrity-update` | `test_security` |

## Design decisions worth knowing

- **Register never auto-logs-in** and shows the same message for a new and an existing e-mail.
- **Search** runs in Python after decryption, on the user's own rows only (max 500), because the
  title and details are encrypted in the database.
- **Without JavaScript** every action still works as a normal form post. With JavaScript, task actions
  use `fetch`, update the page in place and show toasts; the delete confirmation dialog needs JavaScript.
- **Retry** never replays a POST automatically: error pages offer a safe GET, toasts re-send only on click
  and with the same CSRF token.
- The rate limiter is in memory (one process). Behind several workers, replace it with a shared store.
- After you edit source files on purpose, run `python manage.py integrity-update`, otherwise start-up
  prints an integrity warning.
- The audit hash chain detects edited entries and entries removed from the middle. It cannot detect
  removal of the newest entries on its own; for that, export the latest `entry_hash` to another system.
