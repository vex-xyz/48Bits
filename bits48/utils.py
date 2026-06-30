import secrets
import string
import uuid
from datetime import datetime, timezone, timedelta

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*_=+?"
ALL_CHARS = UPPER + LOWER + DIGITS + SYMBOLS


def new_message_id() -> str:
    """Short, URL-safe, collision-resistant message identifier."""
    return uuid.uuid4().hex[:10]


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s)


def human_delta(target: datetime) -> str:
    """Human-readable countdown/elapsed string relative to now."""
    delta = target - now_utc()
    seconds = int(delta.total_seconds())
    if seconds <= 0:
        return "expired"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes or not parts:
        parts.append(f"{minutes}m")
    return " ".join(parts) + " remaining"


def generate_password(groups: int = 4, group_len: int = 3) -> str:
    """
    Generate a secure password in the style: X5p-0$A-25P-%Nb

    Uses the `secrets` CSPRNG exclusively. Guarantees the password
    contains at least one uppercase letter, one lowercase letter, one
    digit, and one symbol.
    """
    while True:
        parts = ["".join(secrets.choice(ALL_CHARS) for _ in range(group_len))
                  for _ in range(groups)]
        password = "-".join(parts)
        flat = password.replace("-", "")
        if (any(c in UPPER for c in flat) and any(c in LOWER for c in flat)
                and any(c in DIGITS for c in flat) and any(c in SYMBOLS for c in flat)):
            return password


# ---------------------------------------------------------------------------
# Menu definitions shared between the interactive prompts and validation
# ---------------------------------------------------------------------------

# Expiration options for Private Mode (label -> timedelta)
EXPIRATION_OPTIONS = [
    ("1 minute", timedelta(minutes=1)),
    ("5 minutes", timedelta(minutes=5)),
    ("30 minutes", timedelta(minutes=30)),
    ("1 hour", timedelta(hours=1)),
    ("12 hours", timedelta(hours=12)),
    ("1 day", timedelta(days=1)),
    ("3 days", timedelta(days=3)),
    ("7 days", timedelta(days=7)),
]

DECRYPTION_LIMIT_OPTIONS = [1, 3, 5, 10]
