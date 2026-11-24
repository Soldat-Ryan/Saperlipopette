"""Normalization of raw USR02 rows into typed, comparable records."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from saperlipopette.columns import DATE_FIELDS, HISTORY_SLOTS, INT_FIELDS, TECH_FIELDS, USER_FIELDS

# Free-text columns: kept as is (only trailing padding removed).
FREE_TEXT_FIELDS = frozenset({"ANAME", "CLASS", "ACCNT", "SECURITY_POLICY", "APPROVER_NAME", "ZBVMASTER"})
EMPTY_BCODE = "0" * 16
EMPTY_PASSCODE = "0" * 40

_DMY_DOT = re.compile(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})$")
_SLASH = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})$")
_MDY_DASH = re.compile(r"^(\d{1,2})-(\d{1,2})-(\d{4})$")
_YMD = re.compile(r"^(\d{4})[./-](\d{1,2})[./-](\d{1,2})$")
_COMPACT = re.compile(r"^(\d{4})(\d{2})(\d{2})$")


@dataclass(slots=True)
class NormalizeReport:
    invalid_dates: int = 0
    invalid_ints: int = 0
    slash_order: str | None = None
    warnings: list[str] = field(default_factory=list)


def detect_slash_order(values: list[str]) -> str:
    """For ``a/b/yyyy`` dates: 'dmy' or 'mdy' (SAP date format 2). Defaults to 'dmy'."""
    dmy = mdy = False
    for v in values:
        m = _SLASH.match(v.strip())
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            dmy |= a > 12
            mdy |= b > 12
    if mdy and not dmy:
        return "mdy"
    return "dmy"


def parse_date(value: str, slash_order: str = "dmy") -> date | None:
    """Parse a SAP-formatted date. Empty or zero dates return ``None``; invalid raises ValueError."""
    v = (value or "").strip()
    if not v or set(v) <= set("0./- "):
        return None
    if m := _DMY_DOT.match(v):
        d, mth, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    elif m := _SLASH.match(v):
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        d, mth = (a, b) if slash_order == "dmy" else (b, a)
    elif m := _MDY_DASH.match(v):
        mth, d, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    elif (m := _YMD.match(v)) or (m := _COMPACT.match(v)):
        y, mth, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    else:
        raise ValueError(f"unrecognized date {value!r}")
    return date(y, mth, d)


def _parse_int(value: str) -> int | None:
    v = (value or "").strip()
    if not v:
        return None
    return int(v)


def norm_hex_hash(value: str, empty: str) -> str:
    v = (value or "").strip().upper()
    if not v or v == empty or set(v) == {"0"}:
        return ""
    return v


@dataclass(slots=True)
class UserRecord:
    """One USR02 row with normalized values (dates as ISO strings, ints as int, hashes upper hex)."""

    fields: dict[str, Any]
    anomalies: list[str] = field(default_factory=list)  # field-level oddities (see anomalies.py)

    @property
    def bname(self) -> str:
        return self.fields["BNAME"]

    @property
    def mandt(self) -> str:
        return self.fields.get("MANDT") or ""

    @property
    def codvn(self) -> str:
        return self.fields.get("CODVN") or ""

    def user_fields(self) -> dict[str, Any]:
        return {k: self.fields.get(k) for k in USER_FIELDS}

    def history(self) -> list[tuple[int, str, str | None, str]]:
        """``(slot, ocod, bcda, codv)`` for non-empty OCOD1..5."""
        out = []
        for i in HISTORY_SLOTS:
            ocod = self.fields.get(f"OCOD{i}") or ""
            if ocod:
                out.append((i, ocod, self.fields.get(f"BCDA{i}"), self.fields.get(f"CODV{i}") or ""))
        return out

    def fingerprint(self) -> str:
        canon = {k: self.fields.get(k) for k in TECH_FIELDS}
        blob = json.dumps(canon, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8", errors="surrogatepass")).hexdigest()


def _normalize_one(raw: dict[str, str], report: NormalizeReport, mandt_override: str | None) -> UserRecord:
    f: dict[str, Any] = {}
    for name in TECH_FIELDS:
        value = raw.get(name, "")
        if name in DATE_FIELDS:
            try:
                d = parse_date(value, report.slash_order or "dmy")
            except ValueError:
                report.invalid_dates += 1
                d = None
            f[name] = d.isoformat() if d else None
        elif name in INT_FIELDS:
            try:
                f[name] = _parse_int(value)
            except ValueError:
                report.invalid_ints += 1
                f[name] = None
        elif name == "BCODE" or name.startswith("OCOD"):
            f[name] = norm_hex_hash(value, EMPTY_BCODE)
        elif name == "PASSCODE":
            f[name] = norm_hex_hash(value, EMPTY_PASSCODE)
        elif name == "PWDSALTEDHASH":
            f[name] = value.strip()
        elif name == "USTYP" or name in ("CODVN", *(f"CODV{i}" for i in HISTORY_SLOTS)):
            f[name] = value.strip()[:1].upper() or None
        elif name == "BNAME":
            f[name] = value
        elif name in FREE_TEXT_FIELDS:
            f[name] = value.rstrip(" ") or None  # free text: a leading space is data
        else:
            f[name] = value.strip() or None
    if mandt_override is not None:
        f["MANDT"] = mandt_override
    elif f.get("MANDT"):
        f["MANDT"] = f["MANDT"].zfill(3)
    from saperlipopette.anomalies import field_anomalies, validity_anomaly  # local: import cycle

    anomalies = field_anomalies(raw)
    if inverted := validity_anomaly(f):
        anomalies.append(inverted)
    return UserRecord(f, anomalies)


def normalize_rows(
    rows: list[dict[str, str]], mandt_override: str | None = None
) -> tuple[list[UserRecord], NormalizeReport]:
    report = NormalizeReport()
    slash_values = [r[f] for r in rows for f in DATE_FIELDS if f in r and "/" in r[f]]
    report.slash_order = detect_slash_order(slash_values) if slash_values else None
    if (
        slash_values
        and report.slash_order == "dmy"
        and not any(int(m.group(1)) > 12 for v in slash_values if (m := _SLASH.match(v.strip())))
    ):
        report.warnings.append("Ambiguous a/b/yyyy dates: assumed DD/MM/YYYY")
    records: list[UserRecord] = []
    for n, raw in enumerate(rows, start=1):
        try:
            records.append(_normalize_one(raw, report, mandt_override))
        except Exception as exc:  # a single broken record must never abort the import
            report.warnings.append(f"record #{n} could not be normalized ({exc.__class__.__name__}), skipped")
    if report.invalid_dates:
        report.warnings.append(f"{report.invalid_dates} invalid date value(s) ignored")
    if report.invalid_ints:
        report.warnings.append(f"{report.invalid_ints} invalid numeric value(s) ignored")
    return records, report
