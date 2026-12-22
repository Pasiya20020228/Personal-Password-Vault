"""Input validation and normalisation for vault data."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from pvault.core.errors import ValidationError
from pvault.core.models import CATEGORIES, DEFAULT_CATEGORY, AccountDraft
from pvault.security.passwords import estimate_strength

MIN_MASTER_PASSWORD_LENGTH = 10
MAX_MASTER_PASSWORD_LENGTH = 1024
MIN_MASTER_PASSWORD_SCORE = 2  # "Fair" or better

TITLE_MAX = 120
USERNAME_MAX = 256
PASSWORD_MAX = 1024
URL_MAX = 2048
NOTES_MAX = 10000
EMAIL_MAX = 254

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


# --------------------------------------------------------------------- master
def master_password_problems(password: str) -> list[str]:
    """Hard requirements for a master password (empty list = acceptable)."""
    if not isinstance(password, str):
        return ["Master password must be text."]
    problems: list[str] = []
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        problems.append(
            f"Use at least {MIN_MASTER_PASSWORD_LENGTH} characters."
        )
    if len(password) > MAX_MASTER_PASSWORD_LENGTH:
        problems.append(
            f"Use at most {MAX_MASTER_PASSWORD_LENGTH} characters."
        )
    if password.strip() == "":
        problems.append("The master password cannot be only spaces.")
    if not problems:
        strength = estimate_strength(password)
        if strength.score < MIN_MASTER_PASSWORD_SCORE:
            problems.append(
                "This password is too easy to guess. Avoid common words, repeated "
                "patterns and short passwords; a long passphrase works well."
            )
    return problems


# ---------------------------------------------------------------------- email
def normalize_email(value: str) -> str:
    """Validate and normalise an email address. Raises ValueError."""
    if not isinstance(value, str):
        raise ValueError("Email address must be text.")
    email = value.strip().lower()
    if not email or len(email) > EMAIL_MAX or not _EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address.")
    local, _, domain = email.rpartition("@")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("Enter a valid email address.")
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        raise ValueError("Enter a valid email address.")
    return email


def validate_email(value: str) -> str:
    """Same as :func:`normalize_email` but raises ValidationError."""
    try:
        return normalize_email(value)
    except ValueError as exc:
        raise ValidationError({"email": str(exc)}) from None


def mask_email(email: str) -> str:
    """Mask an email for display: ``someone@example.com`` -> ``so•••@example.com``."""
    local, sep, domain = email.partition("@")
    if not sep:
        return "•••"
    if len(local) <= 2:
        masked_local = local[:1] + "•••"
    else:
        masked_local = local[:2] + "•••"
    return f"{masked_local}@{domain}"


# ------------------------------------------------------------------------ URL
def normalize_url(value: str) -> str:
    """Return a safe http(s) URL, or "" for empty input. Raises ValueError."""
    if not isinstance(value, str):
        raise ValueError("Website URL must be text.")
    url = value.strip()
    if not url:
        return ""
    if len(url) > URL_MAX:
        raise ValueError("Website URL is too long.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("Website URL cannot contain spaces or control characters.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// links are supported.")
    host = parsed.hostname or ""
    if (
        not parsed.netloc
        or "." not in host
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
    ):
        raise ValueError("Enter a valid website address, for example example.com.")
    return url


# -------------------------------------------------------------------- account
def validate_account_draft(draft: AccountDraft) -> AccountDraft:
    """Validate and normalise an account draft.

    Raises :class:`ValidationError` with per-field messages. Messages never
    echo the submitted password.
    """
    errors: dict[str, str] = {}

    title = draft.title.strip() if isinstance(draft.title, str) else ""
    if not title:
        errors["title"] = "Title is required."
    elif len(title) > TITLE_MAX:
        errors["title"] = f"Title must be {TITLE_MAX} characters or fewer."
    elif any(ord(ch) < 32 for ch in title):
        errors["title"] = "Title cannot contain control characters."

    username = draft.username.strip() if isinstance(draft.username, str) else ""
    if len(username) > USERNAME_MAX:
        errors["username"] = f"Username must be {USERNAME_MAX} characters or fewer."

    password = draft.password if isinstance(draft.password, str) else ""
    if len(password) > PASSWORD_MAX:
        errors["password"] = f"Password must be {PASSWORD_MAX} characters or fewer."

    url = ""
    try:
        url = normalize_url(draft.url)
    except ValueError as exc:
        errors["url"] = str(exc)

    notes = draft.notes if isinstance(draft.notes, str) else ""
    notes = notes.strip()
    if len(notes) > NOTES_MAX:
        errors["notes"] = f"Notes must be {NOTES_MAX} characters or fewer."
    elif any(ord(ch) < 32 and ch not in "\n\t" for ch in notes):
        errors["notes"] = "Notes contain unsupported control characters."

    category = draft.category if draft.category in CATEGORIES else None
    if category is None:
        if not isinstance(draft.category, str) or not draft.category.strip():
            category = DEFAULT_CATEGORY
        else:
            errors["category"] = "Choose a valid category."

    if errors:
        raise ValidationError(errors)

    return AccountDraft(
        title=title,
        username=username,
        password=password,
        url=url,
        notes=notes,
        category=category or DEFAULT_CATEGORY,
        favorite=bool(draft.favorite),
    )
