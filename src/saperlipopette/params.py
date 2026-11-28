"""Password-policy parameters (RZ11 / RSPARAM / RSPFPAR export).

Written defensively without a real sample: a profile parameter is ``area/name`` (e.g.
``login/min_password_lng``); the value taken is the first token after the name (the user-defined
value in RSPARAM output, which is what is active). To be confirmed against a real export.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette import db
from saperlipopette.importer import validate_sid
from saperlipopette.textio import read_text_file

# A profile parameter name: one or more "area/sub" segments, e.g. login/password_max_idle_productive.
_PARAM = re.compile(r"\b([a-zA-Z_][\w]*(?:/[\w.-]+)+)\b")

# Policy parameters we care about for the "usable but KO" explanation and findings.
POLICY_PARAMS = (
    "login/min_password_lng",
    "login/password_expiration_time",
    "login/password_max_idle_initial",
    "login/password_max_idle_productive",
    "login/password_downwards_compatibility",
    "login/password_hash_algorithm",
    "login/disable_password_logon",
    "login/no_automatic_user_sapstar",
    "login/fails_to_user_lock",
    "login/failed_user_auto_unlock",
    "login/password_history_size",
    "login/password_compliance_to_current_policy",
    "login/password_change_waittime",
    "login/min_password_digits",
    "login/min_password_letters",
    "login/min_password_specials",
    "login/min_password_lowercase",
    "login/min_password_uppercase",
)


@dataclass(slots=True)
class ParamsResult:
    sid: str
    params: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.params)


def _value_after(line: str, name: str) -> str | None:
    """The first non-empty token after the parameter name (handles |, TAB, multiple spaces)."""
    idx = line.find(name)
    rest = line[idx + len(name) :]
    for part in re.split(r"[|\t]|\s{2,}", rest):
        part = part.strip()
        if part:
            return part
    return None


def parse_params(text_lines: list[str]) -> dict[str, str]:
    """Return ``{parameter_name: value}`` from an RSPARAM/RZ11 export."""
    out: dict[str, str] = {}
    for line in text_lines:
        if "/" not in line:
            continue
        m = _PARAM.search(line)
        if not m:
            continue
        name = m.group(1)
        if "/" not in name or name.lower().startswith(("http", "https", "file", "c:", "/user", "/mnt")):
            continue
        value = _value_after(line, name)
        if value is not None and name not in out:
            out[name] = value
    return out


def import_params(conn: sqlite3.Connection, path: str | Path, sid: str, label: str = "") -> ParamsResult:
    sid = validate_sid(sid)
    tf = read_text_file(path)
    params = parse_params(tf.lines)
    result = ParamsResult(sid=sid, params=params)
    if not params:
        result.warnings.append("no profile parameter (area/name) found — check the export format")
    else:
        found_policy = [p for p in POLICY_PARAMS if p in params]
        if not found_policy:
            result.warnings.append("no login/* policy parameter found among the parsed parameters")
    with conn:
        system_id = db.get_or_create_system(conn, sid, label)
        conn.executemany(
            "INSERT INTO params(system_id, name, value, imported_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(system_id, name) DO UPDATE SET value=excluded.value,"
            " imported_at=excluded.imported_at",
            [(system_id, name, value, db.now_iso()) for name, value in params.items()],
        )
    return result


def policy_for(conn: sqlite3.Connection, sid: str, label: str = "") -> dict[str, str]:
    system_id = db.find_system(conn, sid.upper(), label)
    if system_id is None:
        return {}
    return {
        r["name"]: r["value"]
        for r in conn.execute("SELECT name, value FROM params WHERE system_id = ?", (system_id,))
    }


def _pint(value: object) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def policy_weaknesses(policy: dict[str, str]) -> list[tuple[str, str]]:
    """Hardening gaps in a policy dict: list of (parameter, reason). Single source for report + findings."""
    if not policy:
        return []
    out: list[tuple[str, str]] = []
    dc = _pint(policy.get("login/password_downwards_compatibility"))
    if dc is not None and dc != 0:
        out.append(
            ("login/password_downwards_compatibility", "legacy BCODE/PASSCODE still accepted at logon")
        )
    ml = _pint(policy.get("login/min_password_lng"))
    if ml is not None and ml < 8:
        out.append(("login/min_password_lng", "minimum password length below 8"))
    exp = _pint(policy.get("login/password_expiration_time"))
    if exp is not None and exp == 0:
        out.append(("login/password_expiration_time", "passwords never expire"))
    star = _pint(policy.get("login/no_automatic_user_sapstar"))
    if star is not None and star == 0:
        out.append(("login/no_automatic_user_sapstar", "SAP* emergency-user fallback not disabled"))
    fl = _pint(policy.get("login/fails_to_user_lock"))
    if fl is not None and fl == 0:
        out.append(("login/fails_to_user_lock", "no automatic lock after repeated failed logons"))
    return out
