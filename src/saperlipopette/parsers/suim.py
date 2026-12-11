"""SUIM parser: users authorized for a transaction (SUIM / RSUSR002 dynamic list export).

One robust parser covers every observed variant instead of fixed line indices:

- count line: ``Nbre utilisateurs sélectionnés: N`` or ``(N entrées sélectionnées)``;
- system line: ``Système  SID  Mandant  NNN  ...`` or ``Système (mandant) SID ( NNN ) ...``
  (spaces or tabs);
- transaction line: ``Code de transaction  TCODE`` / ``Code transaction  TCODE``;
- data table: pipe-delimited or tab-delimited, column 1 = the user name.

The exported SID / client / transaction and the announced count are checked against what is
actually read and, optionally, against the targeted system.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from saperlipopette.textio import TextFile, has_control_chars, printable

# Count: FR "Nbre utilisateurs sélectionnés: 138" / "(N entrées sélectionnées)", EN "Number of Users
# Selected: 5" (accents may be mangled in latin-1 → tolerant class).
_COUNT_SIMPLE = re.compile(
    r"Nbre\s+utilisateurs\s+s.lectionn.s\s*:\s*(\d+)|Number\s+of\s+Users\s+Selected\s*:\s*(\d+)",
    re.IGNORECASE,
)
_COUNT_PAREN = re.compile(r"\(\s*(\d+)\s+entr.es\s+s.lectionn.es\s*\)", re.IGNORECASE)
# System + client, all layouts (whitespace already normalized to single spaces).
# FR "Système SID Mandant NNN", "Système (mandant) SID ( NNN )", EN "System SID Client NNN".
_SYS_SIMPLE = re.compile(
    r"Syst.me\s+([A-Za-z0-9]{3})\s+Mandant\s+(\d{1,3})|System\s+([A-Za-z0-9]{3})\s+Client\s+(\d{1,3})",
    re.IGNORECASE,
)
_SYS_PAREN = re.compile(r"Syst.me\s*\(mandant\)\s+([A-Za-z0-9]{3})\s*\(\s*(\d{1,3})\s*\)", re.IGNORECASE)
# FR "Code (de) transaction TCODE", EN "Transaction Code TCODE".
_TCODE = re.compile(
    r"Code\s+(?:de\s+)?transaction\s+([A-Za-z0-9_/]+)|Transaction\s+Code\s+([A-Za-z0-9_/]+)",
    re.IGNORECASE,
)
_CHECKER = re.compile(r"(?:V.rifi.|Contr.l.)\s+par\s+(\S+)|Checked\s+by\s+(\S+)", re.IGNORECASE)
# BNAME column header: FR "Utilisateur" (or abbreviated "Util."), EN "User name".
_USER_HEADER = re.compile(r"Utilis|Util\.|User\s*name", re.IGNORECASE)
# The OTHER SUIM report ("Transactions per user"): one user -> many tcodes. Its table header is
# "Transaction Code | Transaction text"; the user is the selection criterion.
_TX_HEADER = re.compile(r"Transaction\s+Code|Code\s+(?:de\s+)?transaction", re.IGNORECASE)
_TX_COUNT = re.compile(r"Number\s+of\s+transactions\s+selected\s*:\s*([\d.\s ]+)", re.IGNORECASE)
_SEL_USER = re.compile(r"(?:Utilisateur|User)\s+([A-Za-z0-9_.*/$-]+)", re.IGNORECASE)
_DASHES = re.compile(r"^[\s|+-]*$")
_PAGE = re.compile(r"Edition\s+de\s+liste", re.IGNORECASE)


@dataclass(slots=True)
class SuimResult:
    sid: str | None = None
    mandt: str | None = None
    tcode: str | None = None  # the selected tcode, for the "users per transaction" report
    announced_count: int | None = None
    checked_by: str | None = None
    delimiter: str = "pipe"
    bnames: list[str] = field(default_factory=list)  # users, for "users per transaction"
    # "transactions per user" report: one user -> many tcodes.
    by_user: bool = False
    bname: str | None = None  # the selected user, for the "transactions per user" report
    tcodes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return len(self.tcodes) if self.by_user else len(self.bnames)


class SuimParseError(ValueError):
    pass


def _norm_ws(line: str) -> str:
    return " ".join(line.replace("\t", " ").split())


def _cells_pipe(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return s.split("|")


def _looks_like_bname(value: str) -> bool:
    v = value.strip(" ")
    if not v or len(v) > 40:
        return False
    # A real SUIM user cell is a single token (no inner run of spaces) unless it is corrupted.
    return has_control_chars(v) or " " not in v.strip()


def _ascii_lower(c: str) -> str:
    return unicodedata.normalize("NFKD", c).encode("ascii", "ignore").decode().lower()


def parse_suim(tf: TextFile) -> SuimResult:
    lines = tf.lines
    result = SuimResult()
    # Two report shapes: "users per transaction" (a 'User name' table) and "transactions per user"
    # (a 'Transaction Code' table). Prefer the user table; fall back to the tcode table.
    header_idx = next(
        (i for i, ln in enumerate(lines) if _USER_HEADER.search(ln) and ("|" in ln or "\t" in ln)), None
    )
    if header_idx is None:
        header_idx = next(
            (i for i, ln in enumerate(lines) if _TX_HEADER.search(ln) and ("|" in ln or "\t" in ln)), None
        )
        result.by_user = header_idx is not None
    if header_idx is None:
        raise SuimParseError("no SUIM table found ('User name' or 'Transaction Code' header line)")
    header = lines[header_idx]
    result.delimiter = "pipe" if header.lstrip().startswith("|") else "tab"

    # Metadata from the lines above the header. Regexes use alternations (FR/EN), so read the
    # capture groups that actually matched, in order.
    def _groups(m: re.Match[str] | None) -> list[str]:
        return [g for g in m.groups() if g is not None] if m else []

    for raw in lines[:header_idx]:
        norm = _norm_ws(raw)
        if result.sid is None:
            g = _groups(_SYS_SIMPLE.search(norm) or _SYS_PAREN.search(norm))
            if len(g) >= 2:
                result.sid = g[0].upper()
                result.mandt = g[1].zfill(3)
        if result.checked_by is None:
            g = _groups(_CHECKER.search(norm))
            if g:
                result.checked_by = g[0]
        if result.by_user:
            if result.announced_count is None:
                g = _groups(_TX_COUNT.search(norm))
                if g:
                    result.announced_count = int(re.sub(r"\D", "", g[0]) or "0")
            if result.bname is None:
                m = _SEL_USER.search(norm)
                if m:
                    result.bname = m.group(1)
        else:
            if result.announced_count is None:
                g = _groups(_COUNT_SIMPLE.search(norm) or _COUNT_PAREN.search(norm))
                if g:
                    result.announced_count = int(g[0])
            if result.tcode is None and "transaction" in norm.lower():
                g = _groups(_TCODE.search(norm))
                if g:
                    result.tcode = g[0].upper()

    values = _column_values(lines, header_idx, result.delimiter, _target_column(header, result))
    if result.by_user:
        result.tcodes = [v for v in values if _looks_like_tcode(v)]
    else:
        # The tab layout can grab a stray cell, so validate user names there (the pipe layout is
        # column-exact and keeps a genuine leading space).
        bn = values if result.delimiter == "pipe" else [v for v in values if _looks_like_bname(v)]
        result.bnames = [b for b in bn if "utilisat" not in b.lower() and b.lower() != "user name"]

    if result.by_user and not result.bname:
        result.warnings.append("selected user not found in header")
    if not result.by_user and not result.tcode:
        result.warnings.append("transaction code not found in header")
    if result.sid is None:
        result.warnings.append("system/client not found in header")
    noun = "transaction" if result.by_user else "user"
    if result.announced_count is not None and result.announced_count != result.row_count:
        result.warnings.append(
            f"header announces {result.announced_count} {noun}(s), {result.row_count} parsed"
        )
    weird = [b for b in result.bnames if has_control_chars(b)]
    if weird:
        result.warnings.append(
            f"{len(weird)} user name(s) with control characters: "
            + ", ".join(printable(b) for b in weird[:3])
        )
    return result


def _bname_column(cells: list[str]) -> int:
    for i, c in enumerate(cells):
        norm = _ascii_lower(c)
        if "utilisat" in norm or "user name" in norm or norm.strip() == "user":
            return i
    return 0


def _target_column(header: str, result: SuimResult) -> int:
    cells = _cells_pipe(header) if result.delimiter == "pipe" else header.split("\t")
    if not result.by_user:
        return _bname_column(cells)
    for i, c in enumerate(cells):
        norm = _ascii_lower(c)
        if "transaction code" in norm or ("code" in norm and "transaction" in norm):
            return i
    return 1 if result.delimiter == "tab" else 0


def _looks_like_tcode(value: str) -> bool:
    # A transaction code is SAP field TCODE (CHAR20) with no spaces; it may hold symbols such as
    # '%' (e.g. SUB%) or '/', so only reject blanks, over-long values and anything with whitespace.
    v = value.strip(" ")
    return bool(v) and len(v) <= 20 and not any(ch.isspace() for ch in v)


def _column_values(lines: list[str], header_idx: int, delimiter: str, col: int) -> list[str]:
    """Stripped values of column ``col`` for every data row (margin-aware for the pipe layout, so a
    genuine leading space in a user name survives)."""
    out: list[str] = []
    if delimiter == "pipe":
        raw_values: list[str] = []
        for ln in lines[header_idx + 1 :]:
            if _DASHES.match(ln) or not ln.strip() or _PAGE.search(ln) or not ln.lstrip().startswith("|"):
                continue
            cells = _cells_pipe(ln)
            if len(cells) > col:
                raw_values.append(cells[col])
        margin = _common_margin(raw_values)
        for raw in raw_values:
            name = raw[margin:].rstrip(" ") if raw.startswith(" " * margin) else raw.strip(" ")
            if name:
                out.append(name)
    else:
        for ln in lines[header_idx + 1 :]:
            if not ln.strip() or _PAGE.search(ln) or _DASHES.match(ln):
                continue
            toks = ln.split("\t")
            name = next((t.strip(" ") for t in toks[col:] if t.strip(" ")), "")
            if name:
                out.append(name)
    return out


def _common_margin(values: list[str]) -> int:
    counts: dict[int, int] = {}
    for v in values:
        if v.strip(" "):
            n = len(v) - len(v.lstrip(" "))
            counts[n] = counts.get(n, 0) + 1
    return max(counts, key=lambda n: (counts[n], -n)) if counts else 0
