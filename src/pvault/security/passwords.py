"""Password generation and strength estimation.

Generation uses ``secrets.SystemRandom`` (the operating system CSPRNG).
Strength estimation is a transparent, conservative estimate intended for
user feedback — not a guarantee against guessing attacks.
"""

from __future__ import annotations

import math
import random
import secrets
from dataclasses import dataclass

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"

# Characters that are easy to confuse in common fonts.
AMBIGUOUS_CHARS = frozenset("Il1O0o|`'\"\\")

MIN_LENGTH = 8
MAX_LENGTH = 64
DEFAULT_LENGTH = 20

STRENGTH_LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")

# Small sample of the most common passwords (lower-case). A match caps the
# estimated entropy no matter how long the password looks.
_COMMON_PASSWORDS = frozenset(
    {
        "123456", "123456789", "12345678", "password", "qwerty", "12345", "1234567",
        "111111", "1234567890", "123123", "abc123", "1234", "password1", "iloveyou",
        "1q2w3e4r", "000000", "qwerty123", "zaq12wsx", "dragon", "sunshine",
        "princess", "letmein", "654321", "monkey", "27653", "1qaz2wsx", "123321",
        "qwertyuiop", "superman", "asdfghjkl", "welcome", "admin", "login",
        "passw0rd", "p@ssw0rd", "p@ssword", "master", "hello", "freedom", "whatever",
        "qazwsx", "trustno1", "football", "baseball", "shadow", "michael", "jennifer",
        "changeme", "secret", "password123", "admin123", "root", "toor", "guest",
        "qwerty1", "1q2w3e", "q1w2e3r4", "asdfgh", "zxcvbnm", "qazwsxedc",
    }
)


@dataclass(frozen=True)
class GeneratorOptions:
    length: int = DEFAULT_LENGTH
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    avoid_ambiguous: bool = False

    def validate(self) -> None:
        if isinstance(self.length, bool) or not isinstance(self.length, int):
            raise ValueError("length must be an integer")
        if not MIN_LENGTH <= self.length <= MAX_LENGTH:
            raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")
        if not (self.use_upper or self.use_lower or self.use_digits or self.use_symbols):
            raise ValueError("At least one character set must be enabled")


def _pools(options: GeneratorOptions) -> list[str]:
    """Return the enabled character pools, honouring the ambiguity filter."""
    pools: list[str] = []
    if options.use_lower:
        pools.append(LOWER)
    if options.use_upper:
        pools.append(UPPER)
    if options.use_digits:
        pools.append(DIGITS)
    if options.use_symbols:
        pools.append(SYMBOLS)
    if options.avoid_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
    return pools


def generate_password(
    options: GeneratorOptions | None = None,
    rng: random.Random | None = None,
) -> str:
    """Generate a random password containing at least one character per enabled set."""
    opts = options or GeneratorOptions()
    opts.validate()
    gen = rng if rng is not None else secrets.SystemRandom()

    pools = _pools(opts)
    if any(not pool for pool in pools):
        raise ValueError("A selected character set is empty")
    if opts.length < len(pools):
        raise ValueError("Password length is too short for the selected character sets")

    chars = [gen.choice(pool) for pool in pools]
    combined = "".join(pools)
    chars.extend(gen.choice(combined) for _ in range(opts.length - len(pools)))
    gen.shuffle(chars)
    return "".join(chars)


@dataclass(frozen=True)
class StrengthResult:
    score: int  # 0 (very weak) .. 4 (very strong)
    label: str
    entropy_bits: float
    suggestions: tuple[str, ...] = ()


def _repeated_period(password: str) -> int | None:
    """Smallest period p such that password == password[:p] repeated."""
    length = len(password)
    for period in range(1, length // 2 + 1):
        if length % period == 0 and password == password[:period] * (length // period):
            return period
    return None


def estimate_strength(password: str) -> StrengthResult:
    """Estimate password strength from length, character variety and patterns."""
    if not password:
        return StrengthResult(0, STRENGTH_LABELS[0], 0.0, ("Enter a password.",))

    pool = 0
    classes = 0
    if any(ch.islower() for ch in password):
        pool += 26
        classes += 1
    if any(ch.isupper() for ch in password):
        pool += 26
        classes += 1
    if any(ch.isdigit() for ch in password):
        pool += 10
        classes += 1
    if any(not ch.isalnum() for ch in password):
        # Printable ASCII punctuation + space
        pool += 33
        classes += 1
    if pool == 0:
        # Non-ASCII characters: use the count of distinct code points present.
        distinct = len(set(password))
        pool = max(distinct, 2)
        classes = 1

    bits = len(password) * math.log2(pool)
    suggestions: list[str] = []

    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or lowered.strip("!@#$%^&*()0123456789") in _COMMON_PASSWORDS:
        bits = min(bits, 8.0)
        suggestions.append("This is a commonly used password. Choose something unique.")

    period = _repeated_period(password)
    if period is not None and period < len(password):
        base = lowered[:period].strip("!@#$%^&*()-_=+[]{};:,.?0123456789")
        if base in _COMMON_PASSWORDS:
            bits = min(bits, 8.0)
        else:
            bits = min(bits, period * math.log2(pool))
        suggestions.append("Avoid repeating the same pattern.")

    if len(set(password)) == 1:
        bits = min(bits, 4.0)
        suggestions.append("Avoid repeating a single character.")

    if len(password) < 12:
        suggestions.append("Use at least 12 characters for important passwords.")
    if classes < 3 and len(password) < 16:
        suggestions.append("Mix upper case, lower case, digits and symbols, or use a longer passphrase.")

    if bits < 28:
        score = 0
    elif bits < 36:
        score = 1
    elif bits < 60:
        score = 2
    elif bits < 80:
        score = 3
    else:
        score = 4

    return StrengthResult(
        score=score,
        label=STRENGTH_LABELS[score],
        entropy_bits=round(bits, 1),
        suggestions=tuple(suggestions),
    )
