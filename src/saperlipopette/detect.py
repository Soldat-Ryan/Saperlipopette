"""Auto-detect which kind of SAP export a file is, so one command can import a whole folder.

Signatures (checked in order):
- usr02 / ush02: the SE16/SE17 header declares ``Table USR02`` / ``Table USH02``; a CSV without that
  header falls back to the USR02 column layout, split by the USH02-only change columns (MODDA...).
- suim: a "users per transaction" or "transactions per user" table with SUIM metadata.
- params: an RZ11/RSPARAM/RSPFPAR dump (``Parameter Name`` header, or many ``area/name`` param lines).

Where the client (mandant) lives, by kind:
- usr02 / ush02: in the data (the MANDT column), per row;
- suim: in the header ("Client NNN" / "Mandant NNN");
- params: NOT present - profile parameters are instance/system-wide, not per client.
The SID is in the SUIM header and derivable from params DIR paths, but is NOT in USR02/USH02.
"""

from __future__ import annotations

import re

from saperlipopette.textio import TextFile

_TABLE = re.compile(r"Table[:\s|]+\s*(USR02|USH02)\b", re.IGNORECASE)
# Strong SUIM signals (metadata block), present in every SUIM export and absent from a bare SE16N
# table. Checked before the USR02 column fallback so SE16N (which also has a 'User name' column) is
# not mistaken for SUIM.
_SUIM_META = re.compile(
    r"Number of Users Selected|Number of transactions selected"
    r"|Nbre\s+utilisateurs\s+s.lectionn|Utilisateurs par crit"
    r"|Selection Criteria|Crit.res\s+(?:de\s+)?s.lection|Checked\s+by",
    re.IGNORECASE,
)
# Weak SUIM signal (table header only), used only after USR02 detection has failed.
_SUIM_TABLE = re.compile(
    r"User\s*name|Utilisat|Transaction\s+Code|Code\s+(?:de\s+)?transaction", re.IGNORECASE
)
_PARAM_HEADER = re.compile(r"Parameter\s+Name|RSPARAM|RSPFPAR|Profile\s+parameters", re.IGNORECASE)
_PARAM_LINE = re.compile(r"^\s*[A-Za-z][A-Za-z0-9_]*/[A-Za-z0-9_/]+[\s\t]")
_SID_DIR = re.compile(r"/usr/sap/([A-Za-z0-9]{3})/")

KINDS = ("usr02", "ush02", "suim", "params")


def _usr02_family(lines: list[str], head_upper: str) -> str | None:
    """'usr02' / 'ush02' if the columns resolve to a USR02 layout (covers SE16N and CSV), else None."""
    from saperlipopette.parsers.usr02 import ParseError, detect_usr02_format

    try:
        detect_usr02_format(lines)
    except ParseError:
        return None
    return "ush02" if ("MODDA" in head_upper or "MODBE" in head_upper or "MODTI" in head_upper) else "usr02"


def detect_import_kind(tf: TextFile) -> str:
    """Return one of KINDS, or "unknown"."""
    lines = tf.lines
    head = "\n".join(lines[:60])
    head_upper = head.upper()

    m = _TABLE.search(head)  # SE16/SE17 declare the table name
    if m:
        return m.group(1).lower()

    if _SUIM_META.search(head):  # unambiguous SUIM metadata
        return "suim"

    if _PARAM_HEADER.search(head):
        return "params"

    kind = _usr02_family(lines, head_upper)  # SE16N / CSV: resolves to USR02 columns
    if kind:
        return kind

    if _SUIM_TABLE.search(head) and ("|" in head or "\t" in head):
        return "suim"

    if sum(1 for ln in lines[:200] if _PARAM_LINE.match(ln)) >= 15:
        return "params"
    return "unknown"


def infer_sid(tf: TextFile, kind: str | None = None) -> str | None:
    """Best-effort SID from a file's content (SUIM header or params DIR path). None for USR02/USH02."""
    kind = kind or detect_import_kind(tf)
    if kind == "suim":
        from saperlipopette.parsers.suim import SuimParseError, parse_suim

        try:
            return parse_suim(tf).sid
        except SuimParseError:
            return None
    if kind == "params":
        m = _SID_DIR.search(tf.text)
        return m.group(1).upper() if m else None
    return None
