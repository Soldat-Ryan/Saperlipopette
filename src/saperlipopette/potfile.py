"""Import hashcat and john potfiles. Cracks are stored by hash value, independent of snapshots."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette import db
from saperlipopette.cracking import detect_potfile_tool, match_kind, parse_potline
from saperlipopette.hashes import Kind, Status
from saperlipopette.queries import crack_family, load_users
from saperlipopette.textio import read_text_file


@dataclass(slots=True)
class PotfileResult:
    tool: str
    total_lines: int = 0
    ignored: int = 0  # lines with no recognizable SAP hash
    matched_hashes: int = 0  # distinct stored hash values newly cracked
    no_match: int = 0  # well-formed SAP hashes matching no stored hash
    new_cracks: int = 0  # rows inserted/updated in `cracks`
    accounts_newly_cracked: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _cracked_accounts(conn: sqlite3.Connection) -> set[tuple[int, str]]:
    return {(u.import_id, u.bname) for u in load_users(conn) if u.status.status == Status.CRACKED}


def _stored_hash_values(conn: sqlite3.Connection) -> dict[str, set[str]]:
    """Hash value -> the crack families it is stored under (bcode / passcode / pwdsaltedhash)."""
    out: dict[str, set[str]] = {}
    for row in conn.execute("SELECT DISTINCT kind, value FROM hashes WHERE value != ''"):
        out.setdefault(row["value"], set()).add(crack_family(Kind(row["kind"])))
    return out


def default_potfile_paths() -> list[Path]:
    """Standard hashcat/john potfile locations (existence is not checked here)."""
    home = Path.home()
    return [
        home / ".local/share/hashcat/hashcat.potfile",
        home / ".hashcat/hashcat.potfile",
        Path("hashcat.potfile"),
        home / ".john/john.pot",
    ]


def import_potfile(
    conn: sqlite3.Connection, path: str | Path, tool: str = "auto", source: str | None = None
) -> PotfileResult:
    tf = read_text_file(path)
    lines = tf.lines
    if tool == "auto":
        tool = detect_potfile_tool(lines)
    result = PotfileResult(tool=tool)
    stored = _stored_hash_values(conn)
    before = _cracked_accounts(conn)
    seen: set[tuple[str, str]] = set()  # (family, value) already handled this run
    rows: list[tuple[str, str, str, str, str, str]] = []
    now = db.now_iso()
    for raw in lines:
        if not raw.strip():
            continue
        result.total_lines += 1
        pot = parse_potline(raw)
        if pot is None:
            result.ignored += 1
            continue
        families = match_kind(pot.hash_value) and stored.get(pot.hash_value, set())
        if not families:
            # Well-formed SAP hash but not in any snapshot (or kind mismatch): keep it anyway,
            # it may match a later import. Store under every kind its length allows.
            families = {crack_family(k) for k in match_kind(pot.hash_value)}
            if not families:
                result.ignored += 1
                continue
            result.no_match += 1
        else:
            result.matched_hashes += 1
        for family in families:
            if (family, pot.hash_value) in seen:
                continue
            seen.add((family, pot.hash_value))
            rows.append((family, pot.hash_value, pot.password, pot.encoding, source or tf.path.name, now))
    with conn:
        conn.executemany(
            "INSERT INTO cracks(hash_kind, hash_value, password, pw_encoding, source, imported_at) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(hash_kind, hash_value) DO UPDATE SET "
            "password=excluded.password, pw_encoding=excluded.pw_encoding, source=excluded.source, "
            "imported_at=excluded.imported_at",
            rows,
        )
    result.new_cracks = len(rows)
    after = _cracked_accounts(conn)
    result.accounts_newly_cracked = sorted({b for _, b in after - before})
    if result.matched_hashes == 0 and result.no_match == 0 and result.total_lines:
        result.warnings.append("no SAP hash recognized in this potfile (all lines ignored)")
    return result
