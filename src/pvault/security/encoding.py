"""Encoding and time helpers shared across the codebase."""

from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timezone
from typing import Any


def b64e(data: bytes | bytearray | memoryview) -> str:
    """Encode bytes as standard base64 text (used for JSON transport)."""
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text: str) -> bytes:
    """Decode base64 text strictly. Raises ValueError on malformed input."""
    if not isinstance(text, str):
        raise ValueError("Expected base64 text")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid base64 data") from exc


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding.

    The same Python object always produces the same bytes, which makes the
    output safe to use as AES-GCM additional authenticated data (AAD) and as
    an authenticated plaintext payload.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def utc_now_iso(timestamp: float | None = None) -> str:
    """Return an ISO-8601 UTC timestamp such as ``2026-12-22T14:05:09Z``."""
    dt = (
        datetime.now(timezone.utc)
        if timestamp is None
        else datetime.fromtimestamp(timestamp, tz=timezone.utc)
    )
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
