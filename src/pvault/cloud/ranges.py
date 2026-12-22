"""A1-style range parsing used to address sections of the vault file.

The sync engine only needs whole-row writes and reads. Keeping the same range
notation as the original layout means the engine stays simple and the JSON
document can be inspected as plain rows and columns.
"""

from __future__ import annotations

import re

_RANGE_RE = re.compile(r"^([A-Za-z]+)([0-9]*)(?::([A-Za-z]+)([0-9]*))?$")


def col_index(letters: str) -> int:
    value = 0
    for ch in letters.upper():
        value = value * 26 + (ord(ch) - ord("A") + 1)
    return value


def parse_range(range_name: str) -> tuple[str, int, int, int, int | None]:
    """Return ``(section, first_col, last_col, first_row, last_row)`` (1-based).

    ``last_row`` is ``None`` when the range is open-ended (for example
    ``VaultRecords!A:K``). Raises ``ValueError`` for anything malformed.
    """
    if not isinstance(range_name, str) or "!" not in range_name:
        raise ValueError(f"Malformed range: {range_name!r}")
    section, _, part = range_name.partition("!")
    match = _RANGE_RE.match(part)
    if not match or not section:
        raise ValueError(f"Malformed range: {range_name!r}")
    start_col, start_row, end_col, end_row = match.groups()
    first_col = col_index(start_col)
    last_col = col_index(end_col) if end_col else first_col
    first_row = int(start_row) if start_row else 1
    last_row: int | None = int(end_row) if end_row else None
    if end_col and not end_row:
        last_row = None
    if last_col < first_col or (last_row is not None and last_row < first_row):
        raise ValueError(f"Malformed range: {range_name!r}")
    return section, first_col, last_col, first_row, last_row
