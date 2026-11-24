"""Recovering records broken by garbage values (corrupted account names).

Real USR02 exports contain account names made of random bytes: control characters, the column
separator (``|``, TAB, ``;``) or even a line feed. Two generic repairs:

* **too many cells**: the separator is inside a free-text value. Every free-text column is tried
  as the merge point and the candidate whose typed columns (client, dates, numbers, hashes...)
  are valid wins; ties go to BNAME, the usual culprit.
* **record split over several lines**: a line feed is inside a value. Following lines are joined
  back (with ``\\n``) until the record has the expected shape.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from saperlipopette.columns import DATE_FIELDS, HISTORY_SLOTS, INT_FIELDS
from saperlipopette.records import parse_date

# Columns that can hold arbitrary text, in merge priority order.
FREE_TEXT = ("BNAME", "ANAME", "CLASS", "ACCNT", "SECURITY_POLICY", "APPROVER_NAME")
MAX_JOINED_LINES = 6

_HEX16 = re.compile(r"[0-9A-Fa-f]{16}")
_HEX40 = re.compile(r"[0-9A-Fa-f]{40}")
_TIME = re.compile(r"\d{2}:\d{2}:\d{2}|\d{6}")
_SINGLE = frozenset({"CODVN", *(f"CODV{i}" for i in HISTORY_SLOTS)})
_BCODES = frozenset({"BCODE", *(f"OCOD{i}" for i in HISTORY_SLOTS)})


def cell_ok(name: str, raw: str) -> bool:
    """Is ``raw`` a plausible value for column ``name``? (free-text columns always are)."""
    v = raw.strip(" ")
    if not v:
        return True
    if name == "MANDT":
        return v.isdigit() and len(v) <= 3
    if name in DATE_FIELDS:
        try:
            parse_date(v)
        except ValueError:
            try:
                parse_date(v, "mdy")
            except ValueError:
                return False
        return True
    if name in INT_FIELDS:
        return v.lstrip("-").isdigit()
    if name == "LTIME":
        return bool(_TIME.fullmatch(v))
    if name == "USTYP":
        return v[0].isalpha() and (len(v) == 1 or v[1] == " ")
    if name in _SINGLE:
        return len(v) == 1
    if name in _BCODES:
        return bool(_HEX16.fullmatch(v))
    if name == "PASSCODE":
        return bool(_HEX40.fullmatch(v))
    if name == "PWDSALTEDHASH":
        return v.startswith("{x-is")
    if name in ("VERSN", "TZONE", "ZBVMASTER"):
        return len(v) <= 6
    return True


def score(cells: Sequence[str], names: Sequence[str | None]) -> int:
    return sum(cell_ok(n, c) for n, c in zip(names, cells, strict=False) if n)


def fit_cells(cells: list[str], names: Sequence[str | None], sep: str) -> list[str] | None:
    """Merge surplus cells into the free-text column that makes the record valid.

    ``names`` gives the column of each expected cell (``None`` for ignored cells). Returns the
    repaired cells, or ``None`` when the record has fewer cells than expected.
    """
    width = len(names)
    if len(cells) == width:
        return cells
    if len(cells) < width:
        return None
    extra = len(cells) - width
    best: tuple[int, list[str]] | None = None
    for col in FREE_TEXT:
        if col not in names:
            continue
        i = names.index(col)
        merged = [*cells[:i], sep.join(cells[i : i + extra + 1]), *cells[i + extra + 1 :]]
        s = score(merged, names)
        if best is None or s > best[0]:
            best = (s, merged)
    return best[1] if best else None


def fit_padded_tokens(tokens: list[str], names: Sequence[str | None]) -> list[str] | None:
    """Tab-separated SE17: each column is followed by empty padding tokens. A free-text value
    containing TABs spills into its padding (or beyond, when the line has more tokens than the
    header): rebuild it from its whole span, choosing the column that validates best.
    Returns ``None`` when the line has fewer tokens than the header."""
    width = len(names)
    extra = len(tokens) - width
    if extra < 0:
        return None
    named = [i for i, n in enumerate(names) if n]
    cols = [names.index(c) for c in FREE_TEXT if c in names]

    def rebuild(toks: list[str], i: int, e: int) -> list[str]:
        nxt = next((j for j in named if j > i), width)
        value = "\t".join(toks[i : nxt + e]).rstrip("\t")
        return [*toks[:i], value, *([""] * (nxt - i - 1)), *toks[nxt + e :]]

    if extra == 0:
        out = tokens
    elif not cols:
        return None
    else:
        best: tuple[int, list[str]] | None = None
        for i in cols:
            candidate = rebuild(tokens, i, extra)
            s = score(candidate, names)
            if best is None or s > best[0]:
                best = (s, candidate)
        assert best is not None
        out = best[1]
    for i in cols:  # values that spilled into their own padding only
        out = rebuild(out, i, 0)
    return out


def join_continuations(
    lines: list[str], start: int, complete: Callable[[str], bool], sep: str = "\n"
) -> tuple[str, int]:
    """Join ``lines[start]`` with the following lines until ``complete(candidate)`` is true.

    Returns ``(record_text, number_of_lines_consumed)``; when no join completes the record, the
    original line is returned alone (consumed = 1).
    """
    candidate = lines[start]
    for n in range(1, MAX_JOINED_LINES):
        if start + n >= len(lines):
            break
        candidate = candidate + sep + lines[start + n]
        if complete(candidate):
            return candidate, n + 1
    return lines[start], 1
