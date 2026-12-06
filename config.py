"""Configuration for Secure Task Manager.

Secrets (SECRET_KEY, FERNET_KEY) are read from the environment or from a local
`.env` file. They are never stored in source code. On the very first run the
`.env` file is generated with fresh random keys so `python run.py` just works.
"""
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def ensure_env_file(path: Path = ENV_FILE) -> bool:
    """Create `.env` with random keys if it does not exist. Returns True if created."""
    if path.exists():
        return False
    path.write_text(
        "# Generated on first run. Keep this file private and never commit it.\n"
        f"SECRET_KEY={secrets.token_hex(32)}\n"
        f"FERNET_KEY={Fernet.generate_key().decode()}\n",
        encoding="utf-8",
    )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return True


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in ("0", "false", "no", "off", "")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def load_config(overrides: dict | None = None) -> dict:
    overrides = dict(overrides or {})
    _load_env_file(ENV_FILE)

    needs_keys = "SECRET_KEY" not in overrides or "FERNET_KEY" not in overrides
    if needs_keys and not (os.environ.get("SECRET_KEY") and os.environ.get("FERNET_KEY")):
        ensure_env_file()
        _load_env_file(ENV_FILE)

    config = {
        "SECRET_KEY": os.environ.get("SECRET_KEY", ""),
        "FERNET_KEY": os.environ.get("FERNET_KEY", ""),
        "DATABASE": os.environ.get("DATABASE", str(BASE_DIR / "data" / "taskmanager.db")),
        "HTTPS": _env_bool("HTTPS", True),
        "HOST": os.environ.get("HOST", "127.0.0.1"),
        "PORT": _env_int("PORT", 5050),
        # Sessions
        "SESSION_IDLE_SECONDS": _env_int("SESSION_IDLE_SECONDS", 15 * 60),
        "SESSION_ABSOLUTE_SECONDS": _env_int("SESSION_ABSOLUTE_SECONDS", 8 * 60 * 60),
        # Login lockout
        "LOCKOUT_THRESHOLD": _env_int("LOCKOUT_THRESHOLD", 5),
        "LOCKOUT_SECONDS": _env_int("LOCKOUT_SECONDS", 15 * 60),
        # Password reset
        "RESET_TOKEN_TTL_SECONDS": 15 * 60,
        "RESET_EMAIL_SENDER": None,  # callable(email, link); None = print to console
        # Limits
        "MAX_CONTENT_LENGTH": 64 * 1024,
        "QUERY_TIMEOUT_SECONDS": 3.0,
        "TASK_ROW_LIMIT": 500,
        # bucket -> (max requests, window in seconds), counted per client IP
        "RATE_LIMITS": {
            "login": (10, 60),
            "register": (5, 300),
            "forgot": (5, 900),
            "forgot_email": (3, 900),
            "reset": (20, 900),
            "password_change": (5, 900),
            "write": (120, 60),
        },
        # Argon2id parameters
        "ARGON2_TIME_COST": 3,
        "ARGON2_MEMORY_KIB": 64 * 1024,
        "ARGON2_PARALLELISM": 2,
    }
    rate_overrides = overrides.pop("RATE_LIMITS", None)
    config.update(overrides)
    if rate_overrides:
        config["RATE_LIMITS"] = {**config["RATE_LIMITS"], **rate_overrides}

    if len(config["SECRET_KEY"]) < 32:
        raise RuntimeError("SECRET_KEY is missing or too short (need 32+ characters).")
    if not config["FERNET_KEY"]:
        raise RuntimeError("FERNET_KEY is missing.")
    return config
