"""Security primitives: validation, password hashing, tokens, encryption, rate limiting."""
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import deque
from datetime import date

from argon2 import PasswordHasher
from argon2 import exceptions as argon2_exceptions
from cryptography.fernet import Fernet, InvalidToken

GENERIC_LOGIN_ERROR = "Invalid e-mail or password."

EMAIL_MAX = 254
PASSWORD_MIN = 12
PASSWORD_MAX = 128
TITLE_MAX = 120
DETAILS_MAX = 2000

STATUSES = ("pending", "in_progress", "done")
STATUS_LABELS = {"pending": "Pending", "in_progress": "In progress", "done": "Completed"}

# (id, label, pattern). The patterns are sent to the browser as data attributes
# so the live strength meter uses exactly the same rules as the server.
PASSWORD_RULES = (
    ("length", f"At least {PASSWORD_MIN} characters", r"^[\s\S]{%d,}$" % PASSWORD_MIN),
    ("lower", "One lowercase letter", r"[a-z]"),
    ("upper", "One uppercase letter", r"[A-Z]"),
    ("digit", "One number", r"[0-9]"),
    ("symbol", "One symbol (for example ! ? # @)", r"[^A-Za-z0-9]"),
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# ---------------------------------------------------------------- validation

def validate_email(raw) -> tuple[str, str | None]:
    """Return (normalised_email, error). error is None when the address is valid."""
    if not isinstance(raw, str):
        return "", "Enter your e-mail address."
    email = raw.strip().lower()
    if not email:
        return "", "Enter your e-mail address."
    if len(email) > EMAIL_MAX:
        return "", f"E-mail must be at most {EMAIL_MAX} characters."
    if not _EMAIL_RE.match(email):
        return "", "Enter a valid e-mail address, like name@example.com."
    return email, None


def validate_password(password) -> list[str]:
    """Return the list of unmet requirements (empty list = valid)."""
    if not isinstance(password, str) or password == "":
        return ["Enter a password."]
    if len(password) > PASSWORD_MAX:
        return [f"Use at most {PASSWORD_MAX} characters."]
    return [label for _, label, pattern in PASSWORD_RULES if not re.search(pattern, password)]


def parse_task_form(form) -> tuple[dict, dict]:
    """Validate a task form. Returns (clean_data, errors_by_field)."""
    errors: dict[str, str] = {}

    title = _CONTROL_RE.sub("", str(form.get("title", ""))).replace("\r", " ").replace("\n", " ").strip()
    if not title:
        errors["title"] = "Give the task a title."
    elif len(title) > TITLE_MAX:
        errors["title"] = f"Title must be at most {TITLE_MAX} characters."

    details = _CONTROL_RE.sub("", str(form.get("details", ""))).replace("\r\n", "\n").strip()
    if len(details) > DETAILS_MAX:
        errors["details"] = f"Details must be at most {DETAILS_MAX} characters."

    due_raw = str(form.get("due_date", "")).strip()
    due_date = None
    if due_raw:
        try:
            parsed = date.fromisoformat(due_raw)
            if not 2000 <= parsed.year <= 2100:
                raise ValueError
            due_date = parsed.isoformat()
        except ValueError:
            errors["due_date"] = "Enter a valid date."

    status = str(form.get("status", "pending")).strip() or "pending"
    if status not in STATUSES:
        errors["status"] = "Choose a valid status."

    data = {"title": title, "details": details, "due_date": due_date, "status": status}
    return data, errors


# ----------------------------------------------------------------- passwords

def make_hasher(config) -> PasswordHasher:
    """Argon2id hasher (argon2-cffi defaults to the Argon2id variant)."""
    return PasswordHasher(
        time_cost=config["ARGON2_TIME_COST"],
        memory_cost=config["ARGON2_MEMORY_KIB"],
        parallelism=config["ARGON2_PARALLELISM"],
    )


def verify_password(hasher: PasswordHasher, password_hash: str, password: str) -> bool:
    try:
        return hasher.verify(password_hash, password)
    except (argon2_exceptions.VerificationError, argon2_exceptions.InvalidHashError):
        return False


# -------------------------------------------------------------------- tokens

def new_token() -> str:
    """256 bits of randomness, URL-safe."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Only this SHA-256 digest is ever stored; the raw token stays with the client."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sign(secret: str, purpose: str, value: str) -> str:
    message = f"{purpose}:{value}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


# ---------------------------------------------------------------- encryption

class TaskCipher:
    """Fernet (AES-128-CBC + HMAC-SHA256) encryption for task content at rest."""

    UNREADABLE = "[unreadable: encryption key changed]"

    def __init__(self, key: str):
        self._fernet = Fernet(key.encode("utf-8") if isinstance(key, str) else key)

    def encrypt(self, text: str) -> str:
        return self._fernet.encrypt(text.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return self.UNREADABLE


# -------------------------------------------------------------- rate limiter

class RateLimiter:
    """In-memory sliding-window limiter. One instance per app process."""

    def __init__(self):
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        """Register one request. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False, max(1, int(hits[0] + window - now) + 1)
            hits.append(now)
            if len(self._hits) > 20000:
                self._prune(now)
            return True, 0

    def _prune(self, now: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or v[-1] < now - 3600]:
            del self._hits[key]
