# CLAUDE PROMPT — Add 17 screens/features to Secure Task Manager

> **How to use (Claude Code, recommended):**
> 1. Open a terminal in the project root (NOT the `.venv` folder) and run `git init && git add -A && git commit -m "baseline"` (or copy the folder) so you can roll back.
> 2. Start `claude` in that folder. Press Shift+Tab to enter **Plan mode** first if you want to review the plan, then switch to auto-accept edits.
> 3. Paste everything below the line (or save this file in the project and type: `Follow the instructions in @claude_prompt_secure_task_manager.md`).
>
> *If you use Claude.ai chat instead:* it can't run your code, so upload the project files (or a zip) together with this prompt and ask it to deliver the changes in phases (see section 9 note).

---

## ROLE

You are a senior full-stack engineer and UI/UX designer working directly in my project folder with file-reading, file-editing and shell tools. You are extending an EXISTING, working, security-hardened Flask application called **Secure Task Manager**. Your job: add the 17 screens/features listed below, with a polished, modern, responsive GUI, **without weakening any existing security control**.

Work autonomously, but follow the process in section 9. Use a todo/task list to track the 17 screens and tick them off as you go. Do not ask me questions unless something is truly blocking; make sensible decisions and list them at the end. Prefer editing existing files over rewriting them wholesale, and keep each change small enough to review.

## 1. EXISTING PROJECT (read these files first, before writing any code)

Stack: Python 3.10+, Flask 3, SQLite, Jinja2 templates, plain CSS/JS (no build step), argon2-cffi, cryptography (Fernet).

Files: `app.py` (all routes + security controls, factory `create_app`), `security.py`, `database.py` (least-privilege SQLite authorizer + query timeout), `schema.sql`, `audit.py` (hash-chained audit log), `integrity.py` + `integrity_manifest.json`, `config.py`, `manage.py`, `run.py`, `templates/` (base, login, register, tasks, task_form, account, error), `static/style.css`, `static/app.js`, `tests/test_security.py` (29 tests), `README.md`.

Existing routes: `/` (index), `/register`, `/login`, `/logout` (POST), `/tasks`, `/tasks/new`, `/tasks/<public_id>/edit`, `/tasks/<public_id>/status` (POST), `/tasks/<public_id>/delete` (POST), `/account`, `/account/password` (POST).

Existing security model (MUST be preserved):
- Argon2id hashing, login lockout, generic login error (`GENERIC_LOGIN_ERROR`), per-IP rate limiting, body-size limit.
- Server-side sessions: random token in HttpOnly cookie, only the SHA-256 hash stored in DB, idle + absolute expiry, revoked on logout/password change.
- CSRF token on EVERY state-changing request (`csrf_token` form field); anonymous CSRF cookie for logged-out forms.
- Task title/details encrypted at rest (Fernet); every task query filters by `user_id` AND `public_id` (ownership check, no enumeration).
- Parameterised SQL only; strict validation (`validate_email`, `validate_password`, `parse_task_form`).
- Audit log via `record(action, success, detail)` for every sensitive action.
- Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`. Plus nosniff, X-Frame-Options, `Cache-Control: no-store`, etc.
- Source integrity manifest (`integrity.py`).

## 2. HARD RULES (non-negotiable)

1. **CSP compliance.** NO inline `<script>`, NO inline `onclick=` handlers, NO `<style>` blocks, NO `style="..."` attributes in templates, NO CDN links (no Tailwind CDN, Bootstrap CDN, Google Fonts, FontAwesome CDN, etc.). All CSS goes in `static/*.css`, all JS in `static/*.js`. Use a system font stack (or self-hosted `.woff2` in `static/fonts/`). Icons = inline `<svg>` or an SVG sprite in `static/`. If JS needs to set a dynamic width/colour, use CSS classes, `<progress>`/`<meter>`, or set `element.style` from JS (allowed), never inline attributes in markup. Do NOT loosen the CSP.
2. **Never remove or bypass** CSRF, ownership checks, rate limits, lockout, audit logging, encryption at rest, security headers, or session revocation.
3. **No user enumeration.** Login, register and password-reset responses must not reveal whether an e-mail exists. Never show "X attempts remaining" on login.
4. **No secrets in templates/JS/logs.** Never log passwords, tokens or decrypted task content.
5. All new SQL parameterised. All new tables go in `schema.sql` (use `CREATE TABLE IF NOT EXISTS`) and must work with the least-privilege authorizer in `database.py` (read it, extend its allow-list ONLY for the new table(s)).
6. Every new POST route: `@login_required` where applicable, CSRF-checked (the global hook already does it; keep forms sending `csrf_token`), validated input, audit-logged.
7. Don't touch `.env`, `.venv/`, `data/*.db`. Don't add heavy dependencies; if one is truly needed, add it to `requirements.txt` and explain why. Prefer none.
8. The app must still run with `python run.py` (HTTPS on and `HTTPS=0`), and the existing 29 tests must still pass.
9. After finishing, run `python manage.py integrity-update` so the integrity manifest matches the new files.

## 3. DESIGN SYSTEM (the "great GUI" part)

Build one coherent design system in `static/style.css` (split into `static/css/` files if you prefer, but keep it build-step-free):

- Modern SaaS look: clean, lots of whitespace, rounded cards (12–16px), soft shadows, one primary brand colour (keep/refine the current blue `#2f5bea`), semantic colours (success/warning/danger/info).
- CSS variables for colours, spacing, radius, shadows, typography scale. **Light + Dark mode** via `prefers-color-scheme` plus a manual toggle (saved in `localStorage`, applied by `static/app.js` through a `data-theme` attribute on `<html>`).
- Fully **responsive**: mobile-first, works from 360px up; sidebar/top-nav collapses to a hamburger menu on mobile (JS toggles a class, no inline handlers).
- Reusable components: buttons (primary/secondary/danger/ghost, loading state), inputs with labels + helper text + inline error text, cards, badges (status pills), tabs/segmented filters, modal dialog (use native `<dialog>`), toast notifications, empty states with an icon + CTA, skeleton loaders, progress bars, stat cards, stepper/timeline.
- Layout: logged-out pages use a centered auth layout (split screen on desktop: brand panel left, form right). Logged-in pages use an app shell (sidebar on desktop: Dashboard, My Tasks, Create Task, Account, Log out; top bar on mobile).
- Accessibility: semantic HTML, `<label for>`, visible focus rings, `aria-live` for toasts/errors, `aria-invalid` + `aria-describedby` on invalid fields, colour contrast ≥ WCAG AA, `prefers-reduced-motion` respected, full keyboard navigation, dialogs trap focus.
- Subtle motion only (150–250ms transitions, toast slide-in, card hover lift).
- Refactor `base.html` into `base_public.html` (auth/welcome pages) and `base_app.html` (app shell); keep a shared `partials/` folder (`_toast.html`, `_icons.svg.html`, `_task_card.html`, `_form_field.html`, `_empty_state.html`).

## 4. THE 17 SCREENS — what to build, per item

For each item: route, template, behaviour, security notes. Reuse existing routes/templates where they exist and upgrade them.

| # | Screen | Route | What to build |
|---|---|---|---|
| 1 | **Welcome and login** | `GET /` (logged-out), `GET/POST /login` | `/` becomes a real **Welcome** landing page (hero, 3 feature cards: "Encrypted tasks", "Secure sessions", "Audit trail", buttons "Log in" / "Create account"). Logged-in users visiting `/` are redirected to the Dashboard. `/login` is the polished login screen (email, password with show/hide toggle, "Forgot password?" link, link to Register). |
| 2 | **Register** | `GET/POST /register` | Polished sign-up form: email, password, confirm password, live password-strength meter + checklist (driven by the same rules as `validate_password`), terms-style note. |
| 3 | **Dashboard** | `GET /dashboard` (new, default page after login) | Greeting, stat cards (Total / Pending / In progress / Completed), a completion progress bar, "Due soon" and "Overdue" lists, 5 most recent tasks, quick "+ Create task" button, and a small "Recent security activity" card (last 5 audit events of THIS user only, from existing `audit_log` query on `user_id`). All counts via parameterised `WHERE user_id = ?` queries. After login redirect here instead of `/tasks`. |
| 4 | **My Tasks** | `GET /tasks` | Task list as modern cards with status pill, due date (red if overdue), quick actions (View, Edit, Mark in-progress/done, Delete with `<dialog>` confirmation instead of `window.confirm`). Segmented filter tabs: All / Pending / In progress / Completed, plus text search and sort (due date / created). Filtering by status is done server-side (`?status=`), whitelist-validated. Because title/details are encrypted, search is done after decryption in Python on the user's own rows only (never in SQL), capped to a sane row limit. Empty state per tab. |
| 5 | **Create Task** | `GET/POST /tasks/new` | Clean form: title (char counter), details (char counter), due date, status. Inline field errors under each field (not only flash messages). On success go to screen 13. |
| 6 | **Account** | `GET /account`, `POST /account/password` | Profile card (email, state badge, member since, last login), **Change password** card (with strength meter), **Active sessions** summary (count), **Recent activity** table (existing audit query, restyled), and a "Log out" button that leads to screen 15. Keep all existing behaviour (other sessions revoked on password change). |
| 7 | **My Tasks – details** | `GET /tasks/<public_id>` (new) | Read-only detail page: title, full details (preserve line breaks, auto-escaped by Jinja), status pill, created/updated/due dates, a status stepper (Pending → In progress → Done), and Edit / Delete / status-change buttons. Uses the existing `get_owned_task()` (404 if not owner — same response as not found). |
| 8 | **My Tasks – in progress** | `GET /tasks?status=in_progress` | The filtered view/tab of screen 4 with its own header, count, empty state ("Nothing in progress — start one from Pending") and a one-click "Mark done" action. |
| 9 | **My Tasks – completed** | `GET /tasks?status=done` | Filtered view/tab with a success-styled header, completion count, "Reopen" action (sets back to `pending`), and an optional "Clear completed" bulk delete (POST, CSRF, confirmation dialog, only the user's own completed tasks, audit-logged). |
| 10 | **Session Expired – Security alert** | `GET /session-expired` (new) | When a request arrives with a session cookie that is **invalid, idle-expired, absolute-expired or revoked**, the server clears the cookie and redirects to this page instead of silently showing login. Show a security-alert style page (shield/clock icon, amber/red accent): "Your session has ended for your security", reason text based on a generic reason code (`idle`, `expired`, `revoked`) passed via a short-lived signed flash/cookie (NOT a plain query param users can spoof into misleading text; whitelist the codes), button "Log in again", and tip text. Requests with NO cookie still go to normal login. Audit-log `session_expired`. |
| 11 | **Retry** | global component | A reusable "Retry" pattern: (a) on `error.html` (429, 500, 503, etc.) show a "Try again" button that reloads/replays the safe GET; for 429 show a countdown before enabling the button; (b) in toasts for network failures (screen 12) a "Retry" button re-sends the failed request. Retry must never auto-replay a non-idempotent POST without the user clicking it, and must re-use the same CSRF token. |
| 12 | **Network error – inline toast** | `static/app.js` | Progressive enhancement: task actions (mark done/in-progress, reopen, delete, create-from-quick-add if you add one) work as normal form posts without JS, but with JS they use `fetch` (same-origin, includes CSRF token, `Accept: application/json` handling) and update the UI in place. On `fetch` failure / offline (`navigator.onLine`, `TypeError`) / 5xx, show an **inline toast** (`role="alert"`, `aria-live`) "Network error — couldn't reach the server" with a **Retry** button and a dismiss ✕; auto-dismiss other toasts after ~5s but keep error toasts until dismissed. 401/session-expired JSON responses redirect to screen 10. Add small JSON-friendly branches in the routes you touch (return JSON only when `Accept: application/json`/`X-Requested-With` is present; same validation and ownership checks). |
| 13 | **Task created – Success confirmation** | `GET /tasks/<public_id>/created` or `/tasks/<public_id>?created=1` | After creating a task, show a success confirmation screen: animated check icon, "Task created", summary card of the new task (title, due date, status), buttons "View task", "Create another", "Back to My Tasks". Also fire a success toast. Must only render for the owner. |
| 14 | **Password reset** | `GET/POST /password/forgot`, `GET/POST /password/reset/<token>` (new) | Secure flow: (1) user enters e-mail; response is ALWAYS the same generic message ("If that account exists, we've sent reset instructions"); rate-limit per IP and per e-mail. (2) Generate a random 256-bit token, store ONLY its SHA-256 hash in a new `password_resets` table (`token_hash`, `user_id`, `created_at`, `expires_at`, `used`), expiry 15 min, single-use, invalidate older tokens for that user. (3) There's no SMTP server: add a pluggable `send_reset_email()` that, in dev, prints the reset link to the server console and writes a non-sensitive audit entry; make it easy to swap for SMTP later (document in README). (4) Reset page validates token (constant-time, expiry, unused), shows new password + confirm with strength meter, applies `validate_password`, stores Argon2id hash, marks token used, **revokes all sessions** of that user, clears lockout counters, audit-logs it, then redirects to login with a success message. Invalid/expired token → friendly error with link to request a new one. |
| 15 | **Log out – Confirmation** | `GET /logout/confirm` (new), `POST /logout` | The "Log out" buttons open a confirmation page/dialog ("Log out of Secure Task Manager? Your session will be ended on this device."), buttons "Yes, log out" (POST `/logout` with CSRF — keep it POST only) and "Stay logged in". After logout, land on Welcome with a success toast "You have been logged out". Session is revoked server-side (existing behaviour). |
| 16 | **Register – Validation errors** | `POST /register` | Show **per-field inline errors** (email format/length, password rules, confirm mismatch) with red borders, icons, `aria-invalid`, and messages from the existing validators; keep the typed email (never the passwords) in the form after an error; client-side JS gives instant hints but the server remains the source of truth. A duplicate e-mail must NOT say "already registered" (keep the current non-enumerating behaviour). Respond with HTTP 400 on validation failure. |
| 17 | **Login – Error state** | `POST /login` | Error banner at the top of the form using the existing generic message, red field highlight on both inputs, keep the e-mail value, focus moved to the first field, subtle shake animation (disabled for reduced motion). Distinct, non-revealing states for: rate-limited (429 page with Retry countdown, screen 11) and locked account (same generic message — do not reveal lock state). |

## 5. NAVIGATION & FLOW

```
Welcome(1) ─► Login(1/17) ─► Dashboard(3) ─► My Tasks(4) ─► Task details(7)
   │             │  └─ Forgot password(14)       ├─ In progress(8)         │
   └─► Register(2/16)                            ├─ Completed(9)           └─ Edit
                                                 └─ Create Task(5) ─► Success(13)
Account(6) ─► Log out confirmation(15) ─► Welcome
Any request with dead session ─► Session Expired(10) ─► Login
Any failure ─► Inline toast(12) / Error page with Retry(11)
```
Active nav item highlighted; breadcrumbs on detail pages ("My Tasks › Task").

## 6. DATA / SCHEMA CHANGES

- Add `password_resets` table (see #14) to `schema.sql`; extend `database.py` authorizer allow-list for it only.
- No plaintext task data in new tables. No schema changes to `tasks` are required (status values stay `pending`, `in_progress`, `done`).
- Use the existing migration approach (`CREATE TABLE IF NOT EXISTS` on `init_db`) so the existing `data/taskmanager.db` keeps working without deleting it.

## 7. TESTS

Keep all 29 existing tests green and add tests in `tests/` for at least:
- Dashboard shows only the current user's counts (two users).
- Task detail / created-confirmation / filters / bulk-clear return 404 or no data for another user's task.
- `?status=` rejects non-whitelisted values safely.
- Session expired redirect: idle-expired, revoked and invalid cookie → `/session-expired`, cookie cleared; no cookie → `/login`.
- Password reset: generic response for known and unknown e-mail, token single-use, token expiry, old token invalidated, all sessions revoked after reset, weak password rejected, token stored hashed.
- Logout confirmation page needs login; `POST /logout` without CSRF is rejected; GET `/logout` is not allowed to log out.
- Register/login error states: inline errors present, e-mail retained, passwords never echoed, no enumeration difference between existing and non-existing e-mails.
- CSP header unchanged and **no template contains inline `<script>`, `<style>`, `style=` or `on*=` attributes** (write a test that scans `templates/*.html`).
- New POST routes reject missing/invalid CSRF.

Run: `python -m unittest discover -s tests -v`.

## 8. DOCS

Update `README.md`: new screens table (screen → route → template), new `password_resets` table, how password reset works in dev (link printed in console), updated traceability matrix, updated structure table, and the new test count.

## 9. PROCESS (follow in order)

1. **Read** every existing file listed in section 1 using your file tools (don't guess their contents). Summarise in ≤10 lines what you found and your plan, and create your todo list.
2. Build the **design system + base templates + app shell** first (section 3), and migrate the existing pages onto it so the whole app already looks consistent.
3. Implement screens in this order: 1, 17, 2, 16 → 3 → 4, 8, 9 → 5, 13 → 7 → 6 → 15 → 10 → 14 → 11, 12.
4. After each group: run the tests, start the app in the background (`HTTPS=0` is fine for checking), and request the pages with `curl` (or a headless browser if available) to check status codes, headers and rendered HTML. Fix problems before moving on. Make a git commit after each green group so I can roll back step by step.
5. There must be **zero CSP violations** and zero JS errors on every screen. Since you may not have a real browser console, verify by (a) the template-scanning test for inline scripts/styles/handlers, (b) checking the CSP header is unchanged, and (c) reviewing `static/app.js` for syntax and runtime issues (e.g. `node --check static/app.js` if Node is available). Tell me which screens I should open in a browser to double-check manually.
6. Finish: add tests (section 7), update README (section 8), run `python manage.py integrity-update`, run the full test suite, and give me a final report with: files created/changed, routes added, decisions/assumptions you made, how to run, and any manual step I must do.

## 10. DEFINITION OF DONE

- All 17 screens exist, are reachable through the navigation flow above, and look consistent, modern and responsive in light and dark mode.
- App starts with `python run.py`; existing data still works.
- All old + new tests pass; no CSP violations; no inline scripts/styles anywhere.
- No existing security control was removed or weakened; every new feature is covered by the security rules in section 2.
- README and integrity manifest are updated.

Context tip: this is a large task. If your context gets long, summarise progress into a `PROGRESS.md` file (done / next / decisions) so work can continue cleanly in a fresh session.

Start now with step 1 (read the code and post your short plan), then continue straight through the whole process without waiting for me.
