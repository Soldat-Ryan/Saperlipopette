"""Field-level anomaly detection on raw USR02 values (after layout margin removal).

SAP itself never writes a leading space, a control character or an out-of-domain code in these
fields: any such value means the record was written another way (direct DB update, broken
interface, tampering, corrupted export). Anomalies are informative only; values are still
interpreted leniently by ``records``.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from saperlipopette.account import LOCK_BITS
from saperlipopette.columns import DATE_FIELDS, INT_FIELDS, TECH_FIELDS
from saperlipopette.names import name_flags
from saperlipopette.parsers.repair import cell_ok

CODE_VERSIONS = frozenset("ABCDEFGHIX")
USER_TYPES = frozenset("ABCLS")
NAME_FIELDS = ("BNAME", "ANAME")
_SALTED = re.compile(r"^\{(?P<scheme>x-is[A-Za-z0-9]*), ?(?P<iter>\d+)\}(?P<b64>.*)$")


def _bad_chars(value: str) -> str | None:
    cats = {unicodedata.category(c) for c in value}
    if "Cc" in cats:
        return "control chars"
    if "Cf" in cats:
        return "invisible chars"
    if any(unicodedata.category(c).startswith("Z") and c != " " for c in value):
        return "unicode space"
    return None


def _salted_ok(value: str) -> bool:
    m = _SALTED.match(value)
    if not m:
        return False
    try:
        raw = base64.b64decode(m.group("b64"), validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) > 20  # digest + salt


def field_anomalies(raw: dict[str, str]) -> list[str]:
    """Anomalies of one record, as ``"FIELD: what"`` strings (empty list = clean record)."""
    out: list[str] = []
    for name in NAME_FIELDS:
        value = raw.get(name) or ""
        if name == "ANAME" and value:  # BNAME flags are reported separately (names.py)
            out.extend(f"ANAME: {flag}" for flag in name_flags(value))
    for name in TECH_FIELDS:
        if name in NAME_FIELDS:
            continue
        value = raw.get(name)
        if not value:
            continue
        if name in DATE_FIELDS and set(value) <= set(" .0/-"):
            continue  # empty date: "00.00.0000", or "  .  ." when stored as blanks
        if name not in INT_FIELDS and value[:1] == " " and value.strip(" "):
            out.append(f"{name}: leading space")
        bad = _bad_chars(value)
        if bad:
            out.append(f"{name}: {bad}")
        stripped = value.strip(" ")
        if stripped and not bad and not cell_ok(name, stripped):
            out.append(f"{name}: invalid value")
    codvn = (raw.get("CODVN") or "").strip(" ")
    if codvn and codvn[:1].upper() not in CODE_VERSIONS:
        out.append(f"CODVN: unknown code version {codvn[:1]!r}")
    ustyp = (raw.get("USTYP") or "").strip(" ")
    if ustyp and ustyp[:1].upper() not in USER_TYPES:
        out.append(f"USTYP: unknown user type {ustyp[:1]!r}")
    uflag = (raw.get("UFLAG") or "").strip(" ")
    if uflag.isdigit():
        val = int(uflag)
        if val & ~sum(LOCK_BITS):
            out.append(f"UFLAG: unknown lock bits ({uflag})")
        elif val & 1:
            # +1 bit (1/33/65/97): documented but inconsistent lock value (SAP note 1887820)
            out.append(f"UFLAG: inconsistent lock value ({uflag})")
    salted = (raw.get("PWDSALTEDHASH") or "").strip(" ")
    if salted and not _salted_ok(salted):
        out.append("PWDSALTEDHASH: malformed")
    return out


def validity_anomaly(fields: dict) -> str | None:
    """On normalized fields: validity period inverted."""
    gltgv, gltgb = fields.get("GLTGV"), fields.get("GLTGB")
    if gltgv and gltgb and gltgv > gltgb:
        return "GLTGV: after GLTGB (never valid)"
    return None
