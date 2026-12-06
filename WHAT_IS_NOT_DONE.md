# What is NOT done — read this first

This project works: it runs, and its 80 automated tests pass. But some things were left out or done
differently from the original prompt (`claude_prompt_secure_task_manager.md`). Nothing below is hidden
anywhere else, so this list is the full picture.

## 1. Your original project was not used

The prompt says "extend the EXISTING Secure Task Manager". The original project files were never
provided, only the prompt. So the whole application was **rebuilt from scratch** to match the prompt's
description (same file names, same routes, same security model).

What that means for you:

- Your original `app.py`, `security.py`, templates and so on are **not** in here. This is new code.
- The "29 existing tests" in `tests/test_security.py` were **rewritten** to cover the same security
  model. They are not your original 29 tests.
- Your old `data/taskmanager.db` was not migrated. This project starts with an empty database.
- If you must hand in *your* project extended, send the original folder and the 17 screens can be
  ported onto it.

## 2. It is not online

The app only runs on your own computer (`http://127.0.0.1:5050`). Nobody else can open it.
It was not deployed anywhere. Before putting it on the internet for real users, four things must change:

1. **Web server**: `python run.py` uses Flask's development server. Use gunicorn or waitress instead.
2. **Client IP behind a proxy**: on a hosting platform every visitor would look like the same IP
   address, so the rate limits would block everyone together. Add Werkzeug's `ProxyFix`.
3. **E-mail**: see point 3 below.
4. **Storage**: `.env` (the secret keys) and `data/taskmanager.db` must be on a disk that survives
   restarts. If `FERNET_KEY` is lost, every saved task becomes unreadable for good.

## 3. Password-reset e-mails are not sent

There is no mail server. The reset link is **printed in the terminal** where the app runs (look for
the `[DEV]` block). `README.md` shows how to plug in SMTP; that part is not written or tested.

## 4. Smaller limits

- **Delete confirmation needs JavaScript.** With JavaScript turned off, "Delete" and "Clear completed"
  act immediately, without the confirmation dialog.
- **Rate limiting is in memory.** It resets when the app restarts and does not work across several
  server processes.
- **Audit log.** The hash chain detects edited entries and entries removed from the middle. It cannot
  detect removal of the newest entries.
- **Git history.** The prompt asked for one commit per group of screens. There is a single commit for
  the whole build, so step-by-step rollback is not possible.
- **Self-hosted fonts were not added.** The design uses the system font of each computer.

## 5. What was tested, and what was not

Tested:

- 80 automated tests (`python -m unittest discover -s tests -v`).
- A full run in real Chrome: register, login, tasks, dialogs, toasts, the network-error toast with
  Retry, logout, session expired. No CSP violations and no JavaScript errors, in light and dark mode,
  on desktop and at phone width (375 px).
- Start-up in HTTP and HTTPS mode, on macOS, with Python 3.14.

Not tested:

- **Windows.** The steps in `README.md` are standard, but nobody ran them on Windows.
- **Firefox and Safari.** Only Chrome was used.
- **The password-reset pages in a browser.** That flow is covered by the automated tests only.
- **A screen reader.** The accessibility markup is there but was not checked with one.

## 6. Please check these by hand

Open them in your browser once, because a person's eye is the only real check for layout:

1. My Tasks: mark a task done, reopen it, delete it.
2. A task's detail page.
3. Account: change your password.
4. Forgot password: request a link, copy it from the terminal, set a new password.
5. Switch between light and dark with the moon/sun button.

## 7. One rule to remember

After you edit any source file on purpose, run:

```
python manage.py integrity-update
```

Otherwise the app prints an integrity warning each time it starts.
