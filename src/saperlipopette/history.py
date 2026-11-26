"""USH02 (password change history) import: previous hashes, stored as ``history`` for wordlists.

USH02 holds superseded USR02 logon records (same columns plus a change date MODDA/MODTI). Its
hashes are previous passwords: cheap to crack, valuable for wordlists and rotation patterns. They
are attached to the latest USR02 snapshot of the same system/client as ``history`` hashes, so a
potfile crack feeds the wordlists without ever flipping an account to ``cracked``.

No real USH02 sample was available when this was written: the parser reuses the USR02 machinery
(all formats, repair, margins) and should be confirmed against a real export.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette import db
from saperlipopette.hashes import HashRow, Kind, Role, bcode_variant, salted_variant
from saperlipopette.importer import ImportFailure, validate_mandant, validate_sid
from saperlipopette.parsers.usr02 import parse_usr02
from saperlipopette.records import EMPTY_BCODE, EMPTY_PASSCODE, norm_hex_hash, parse_date
from saperlipopette.textio import read_text_file


@dataclass(slots=True)
class Ush02Result:
    rows: int = 0
    accounts: int = 0
    hashes_added: int = 0
    unmatched_accounts: list[str] = field(default_factory=list)  # BNAMEs with no current snapshot
    warnings: list[str] = field(default_factory=list)


def _history_hashes(bname: str, raw: dict[str, str], changed_on: str | None) -> list[HashRow]:
    out: list[HashRow] = []
    bcode = norm_hex_hash(raw.get("BCODE", ""), EMPTY_BCODE)
    if bcode:
        out.append(HashRow(bname, Kind.BCODE, 0, bcode_variant(raw.get("CODVN")), bcode, Role.HISTORY,
                           raw.get("CODVN"), changed_on))  # fmt: skip
    passcode = norm_hex_hash(raw.get("PASSCODE", ""), EMPTY_PASSCODE)
    if passcode:
        out.append(HashRow(bname, Kind.PASSCODE, 0, "F", passcode, Role.HISTORY, None, changed_on))
    salted = (raw.get("PWDSALTEDHASH") or "").strip()
    if salted:
        out.append(
            HashRow(
                bname, Kind.PWDSALTEDHASH, 0, salted_variant(salted), salted, Role.HISTORY, None, changed_on
            )
        )
    return out


def import_ush02(
    conn: sqlite3.Connection, path: str | Path, sid: str, mandant: str | int | None = None, label: str = ""
) -> Ush02Result:
    sid = validate_sid(sid)
    mandant = validate_mandant(mandant)
    tf = read_text_file(path)
    parsed = parse_usr02(tf, expected_table="USH02")  # USH02 shares the USR02 layouts
    result = Ush02Result(rows=len(parsed.rows))

    system_id = db.find_system(conn, sid, label)
    if system_id is None:
        raise ImportFailure(f"unknown system {sid}{'/' + label if label else ''}: import USR02 first")

    # Group history hashes per (mandt, bname).
    per_account: dict[tuple[str, str], list[HashRow]] = defaultdict(list)
    for raw in parsed.rows:
        bname = raw.get("BNAME", "")
        if not bname:
            continue
        mandt = mandant or (raw.get("MANDT") or "").zfill(3)
        if not mandt:
            raise ImportFailure("USH02 export has no MANDT column: --mandant is required")
        changed = None
        for col in ("MODDA", "ERDAT", "TRDAT"):
            if raw.get(col):
                try:
                    d = parse_date(raw[col])
                except ValueError:
                    d = None
                if d:
                    changed = d.isoformat()
                    break
        per_account[(mandt, bname)].extend(_history_hashes(bname, raw, changed))

    added = 0
    accounts = 0
    with conn:
        for (mandt, bname), rows in per_account.items():
            imp = conn.execute(
                "SELECT id FROM imports WHERE system_id = ? AND mandt = ? ORDER BY id DESC LIMIT 1",
                (system_id, mandt),
            ).fetchone()
            if imp is None:
                result.unmatched_accounts.append(bname)
                continue
            import_id = imp["id"]
            in_snapshot = conn.execute(
                "SELECT 1 FROM users WHERE import_id = ? AND bname = ?", (import_id, bname)
            ).fetchone()
            if in_snapshot is None:
                result.unmatched_accounts.append(bname)
                continue
            existing = {
                (r["kind"], r["value"])
                for r in conn.execute(
                    "SELECT kind, value FROM hashes WHERE import_id = ? AND bname = ?", (import_id, bname)
                )
            }
            new_rows = [h for h in rows if (h.kind.value, h.value) not in existing]
            if not new_rows:
                continue
            accounts += 1
            conn.executemany(
                "INSERT INTO hashes(import_id, bname, kind, slot, variant, value, role, is_reference, codv,"
                " changed_on) VALUES (?, ?, ?, ?, ?, ?, 'history', 0, ?, ?)",
                [
                    (import_id, h.bname, h.kind.value, h.slot, h.variant, h.value, h.codv, h.changed_on)
                    for h in new_rows
                ],
            )
            added += len(new_rows)
    result.hashes_added = added
    result.accounts = accounts
    if result.unmatched_accounts:
        n = len(set(result.unmatched_accounts))
        result.warnings.append(f"{n} account(s) in USH02 have no current USR02 snapshot: history ignored")
    for w in parsed.warnings:
        result.warnings.append(w)
    return result
