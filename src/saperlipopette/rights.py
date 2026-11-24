"""SUIM import (users authorized for a transaction) and cross-reference with accounts."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette import db
from saperlipopette.importer import ImportFailure, validate_mandant, validate_sid
from saperlipopette.parsers.suim import parse_suim
from saperlipopette.textio import read_text_file


@dataclass(slots=True)
class SuimImportResult:
    sid: str | None
    mandt: str | None
    tcode: str | None  # set for "users per transaction"; None for "transactions per user"
    announced_count: int | None
    row_count: int
    matched_accounts: int = 0  # bnames also present in the current USR02 snapshot
    import_id: int | None = None
    bname: str | None = None  # set for "transactions per user" (the single selected user)
    warnings: list[str] = field(default_factory=list)


def import_suim(
    conn: sqlite3.Connection,
    path: str | Path,
    sid: str | None = None,
    mandant: str | int | None = None,
    label: str = "",
) -> SuimImportResult:
    """Parse a SUIM export, check coherence, and store the (bname, tcode) rows.

    SID and client come from the file header; ``--sid``/``--mandant`` only force or verify them.
    """
    tf = read_text_file(path)
    parsed = parse_suim(tf)
    warnings = list(parsed.warnings)

    want_sid = validate_sid(sid) if sid else None
    want_mandt = validate_mandant(mandant) if mandant else None
    eff_sid = parsed.sid or want_sid
    eff_mandt = parsed.mandt or want_mandt
    if eff_sid is None:
        raise ImportFailure("SUIM: no system in the header and no --sid given")
    if want_sid and parsed.sid and want_sid != parsed.sid:
        warnings.append(f"header system {parsed.sid} != requested {want_sid}")
    if want_mandt and parsed.mandt and want_mandt != parsed.mandt:
        warnings.append(f"header client {parsed.mandt} != requested {want_mandt}")
    system_id = db.find_system(conn, eff_sid, label)

    if parsed.by_user:
        return _import_tcodes_per_user(conn, path, tf, parsed, eff_sid, eff_mandt, label, system_id, warnings)

    if not parsed.tcode:
        raise ImportFailure("SUIM: no transaction code found in the header")
    bnames = list(dict.fromkeys(parsed.bnames))  # de-dup, keep order
    if len(bnames) != parsed.row_count:
        warnings.append(f"{parsed.row_count - len(bnames)} duplicate user row(s) in the export")

    matched = 0
    if system_id is not None and eff_mandt:
        current = conn.execute(
            "SELECT u.bname FROM users u JOIN current_imports ci ON ci.id = u.import_id "
            "WHERE ci.system_id = ? AND ci.mandt = ?",
            (system_id, eff_mandt),
        ).fetchall()
        snapshot = {r["bname"] for r in current}
        if snapshot:
            matched = sum(1 for b in bnames if b in snapshot)
            missing = len(bnames) - matched
            if missing:
                warnings.append(f"{missing}/{len(bnames)} SUIM user(s) not in the current USR02 snapshot")

    with conn:
        if system_id is None:
            system_id = db.get_or_create_system(conn, eff_sid, label)
        cur = conn.execute(
            "INSERT INTO suim_imports(system_id, mandt, tcode, source_name, file_sha256, announced_count,"
            " row_count, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (system_id, eff_mandt, parsed.tcode, Path(path).name, tf.sha256, parsed.announced_count,
             len(bnames), db.now_iso()),
        )  # fmt: skip
        import_id = int(cur.lastrowid)  # type: ignore[arg-type]
        conn.executemany(
            "INSERT OR IGNORE INTO user_tcodes(suim_import_id, bname, tcode) VALUES (?, ?, ?)",
            [(import_id, b, parsed.tcode) for b in bnames],
        )
    return SuimImportResult(
        sid=eff_sid,
        mandt=eff_mandt,
        tcode=parsed.tcode,
        announced_count=parsed.announced_count,
        row_count=len(bnames),
        matched_accounts=matched,
        import_id=import_id,
        warnings=warnings,
    )


def _import_tcodes_per_user(conn, path, tf, parsed, eff_sid, eff_mandt, label, system_id, warnings):
    """Store a 'transactions per user' SUIM export: one user -> many tcodes, into user_tcodes."""
    if not parsed.bname:
        raise ImportFailure("SUIM: no user found in the 'transactions per user' header")
    bname = parsed.bname
    tcodes = list(dict.fromkeys(parsed.tcodes))  # de-dup, keep order
    if len(tcodes) != parsed.row_count:
        warnings.append(f"{parsed.row_count - len(tcodes)} duplicate transaction row(s) in the export")

    matched = 0
    if system_id is not None and eff_mandt:
        snapshot = {
            r["bname"]
            for r in conn.execute(
                "SELECT u.bname FROM users u JOIN current_imports ci ON ci.id = u.import_id "
                "WHERE ci.system_id = ? AND ci.mandt = ?",
                (system_id, eff_mandt),
            ).fetchall()
        }
        if snapshot:
            matched = 1 if bname in snapshot else 0
            if not matched:
                warnings.append(f"SUIM user {bname} not in the current USR02 snapshot")

    with conn:
        if system_id is None:
            system_id = db.get_or_create_system(conn, eff_sid, label)
        cur = conn.execute(
            "INSERT INTO suim_imports(system_id, mandt, tcode, source_name, file_sha256, announced_count,"
            " row_count, imported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (system_id, eff_mandt, None, Path(path).name, tf.sha256, parsed.announced_count,
             len(tcodes), db.now_iso()),
        )  # fmt: skip
        import_id = int(cur.lastrowid)
        conn.executemany(
            "INSERT OR IGNORE INTO user_tcodes(suim_import_id, bname, tcode) VALUES (?, ?, ?)",
            [(import_id, bname, tc) for tc in tcodes],
        )
    return SuimImportResult(
        sid=eff_sid,
        mandt=eff_mandt,
        tcode=None,
        announced_count=parsed.announced_count,
        row_count=len(tcodes),
        matched_accounts=matched,
        import_id=import_id,
        bname=bname,
        warnings=warnings,
    )


def account_tcodes(
    conn: sqlite3.Connection, sid: str | None = None, mandt: str | None = None
) -> dict[tuple[str, str, str], set[str]]:
    """``(sid, mandt, bname) -> {tcode}`` from all SUIM imports (latest per system/mandt/tcode)."""
    sql = (
        "SELECT s.sid, si.mandt, ut.bname, ut.tcode FROM user_tcodes ut "
        "JOIN suim_imports si ON si.id = ut.suim_import_id "
        "JOIN systems s ON s.id = si.system_id WHERE 1=1"
    )
    args: list[object] = []
    if sid:
        sql += " AND s.sid = ?"
        args.append(sid.upper())
    if mandt:
        sql += " AND si.mandt = ?"
        args.append(str(mandt).zfill(3))
    out: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for row in conn.execute(sql, args):
        out[(row["sid"], row["mandt"] or "", row["bname"])].add(row["tcode"])
    return out
