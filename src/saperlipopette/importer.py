"""USR02 import: parse, fingerprint, diff against the previous snapshot, then write."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from saperlipopette import db
from saperlipopette.columns import USER_FIELDS
from saperlipopette.hashes import HashRow, Kind, classify
from saperlipopette.names import lookalike_groups, name_flags
from saperlipopette.parsers.usr02 import parse_usr02
from saperlipopette.records import UserRecord, normalize_rows
from saperlipopette.textio import has_control_chars, printable, read_text_file

_SID_RE = re.compile(r"^[A-Z][A-Z0-9]{2}$")
MAIN_KINDS = (Kind.BCODE, Kind.PASSCODE, Kind.PWDSALTEDHASH)
DUP_SUFFIX = " [dup {n}]"  # SAP user names cannot contain spaces


class ImportFailure(ValueError):
    pass


def validate_sid(sid: str) -> str:
    s = (sid or "").strip().upper()
    if not _SID_RE.match(s):
        raise ImportFailure(f"invalid SID {sid!r}: 3 characters, a letter then letters/digits")
    return s


def validate_mandant(mandant: str | int | None) -> str | None:
    if mandant is None or mandant == "":
        return None
    m = str(mandant).strip()
    if not m.isdigit() or len(m) > 3:
        raise ImportFailure(f"invalid client (mandant) {mandant!r}: expected 000-999")
    return m.zfill(3)


# --------------------------------------------------------------------------- diff


@dataclass(slots=True)
class Diff:
    previous: dict[str, Any] | None = None
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    hash_changed: list[tuple[str, list[str]]] = field(default_factory=list)
    uflag: list[tuple[str, Any, Any]] = field(default_factory=list)
    validity: list[tuple[str, str, str]] = field(default_factory=list)
    codvn: list[tuple[str, Any, Any]] = field(default_factory=list)
    trdat: list[tuple[str, Any, Any]] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not any(
            (self.added, self.removed, self.hash_changed, self.uflag, self.validity, self.codvn, self.trdat)
        )

    def counts(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "hash changed": len(self.hash_changed),
            "UFLAG changed": len(self.uflag),
            "validity changed": len(self.validity),
            "CODVN changed": len(self.codvn),
            "TRDAT changed": len(self.trdat),
        }


@dataclass(slots=True)
class SnapshotView:
    """Minimal view of a snapshot for diffing: user fields and main hash values per account."""

    users: dict[str, dict[str, Any]]
    hashes: dict[str, dict[str, str]]


def _fmt_validity(f: dict[str, Any]) -> str:
    return f"{f.get('GLTGV') or '-'} → {f.get('GLTGB') or '-'}"


def compute_diff(old: SnapshotView | None, new: SnapshotView, previous: dict[str, Any] | None = None) -> Diff:
    d = Diff(previous=previous)
    if old is None:
        d.added = sorted(new.users)
        return d
    old_names, new_names = set(old.users), set(new.users)
    d.added = sorted(new_names - old_names)
    d.removed = sorted(old_names - new_names)
    for bname in sorted(old_names & new_names):
        o, n = old.users[bname], new.users[bname]
        oh, nh = old.hashes.get(bname, {}), new.hashes.get(bname, {})
        changed = [k.value for k in MAIN_KINDS if oh.get(k.value, "") != nh.get(k.value, "")]
        if changed:
            d.hash_changed.append((bname, changed))
        if (o.get("UFLAG") or 0) != (n.get("UFLAG") or 0):
            d.uflag.append((bname, o.get("UFLAG"), n.get("UFLAG")))
        if (o.get("GLTGV"), o.get("GLTGB")) != (n.get("GLTGV"), n.get("GLTGB")):
            d.validity.append((bname, _fmt_validity(o), _fmt_validity(n)))
        if o.get("CODVN") != n.get("CODVN"):
            d.codvn.append((bname, o.get("CODVN"), n.get("CODVN")))
        if o.get("TRDAT") != n.get("TRDAT"):
            d.trdat.append((bname, o.get("TRDAT"), n.get("TRDAT")))
    return d


def load_snapshot(conn: sqlite3.Connection, import_id: int) -> SnapshotView:
    users: dict[str, dict[str, Any]] = {}
    for row in conn.execute("SELECT * FROM users WHERE import_id = ?", (import_id,)):
        users[row["bname"]] = {f: row[f.lower()] for f in USER_FIELDS}
    hashes: dict[str, dict[str, str]] = defaultdict(dict)
    for row in conn.execute(
        "SELECT bname, kind, value FROM hashes WHERE import_id = ? AND slot = 0 AND value != ''", (import_id,)
    ):
        hashes[row["bname"]][row["kind"]] = row["value"]
    return SnapshotView(users, dict(hashes))


def latest_import(
    conn: sqlite3.Connection, system_id: int, mandt: str, before: int | None = None
) -> dict | None:
    sql = "SELECT * FROM imports WHERE system_id = ? AND mandt = ?"
    args: list[Any] = [system_id, mandt]
    if before is not None:
        sql += " AND id < ?"
        args.append(before)
    row = conn.execute(sql + " ORDER BY id DESC LIMIT 1", args).fetchone()
    return dict(row) if row else None


# --------------------------------------------------------------------------- plan / apply


@dataclass(slots=True)
class ImportPlan:
    sid: str
    label: str
    mandt: str
    source: Path
    file_sha256: str
    rows_sha256: str
    format: str
    encoding: str
    records: list[UserRecord]
    hashes: list[HashRow]
    announced_count: int | None
    file_rows: int
    file_warnings: list[str]  # about the whole file (shown once)
    warnings: list[str]  # about this client's snapshot
    diff: Diff
    lookalikes: list[list[str]] = field(default_factory=list)  # names that read the same
    name_flags: dict[str, int] = field(default_factory=dict)  # flag -> number of accounts
    anomalies: dict[str, int] = field(default_factory=dict)  # field anomaly -> number of accounts
    identical_to: dict[str, Any] | None = None
    same_file_as: list[dict[str, Any]] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return len(self.records)


def _view_from_records(records: list[UserRecord], hashes: list[HashRow]) -> SnapshotView:
    users = {r.bname: r.user_fields() for r in records}
    hv: dict[str, dict[str, str]] = defaultdict(dict)
    for h in hashes:
        if h.slot == 0 and h.value:
            hv[h.bname][h.kind.value] = h.value
    return SnapshotView(users, dict(hv))


def prepare_usr02_import(
    conn: sqlite3.Connection,
    path: str | Path,
    sid: str,
    mandant: str | int | None = None,
    label: str = "",
    fmt: str = "auto",
) -> list[ImportPlan]:
    """Parse ``path`` and build one import plan per client found (nothing is written)."""
    sid = validate_sid(sid)
    mandant = validate_mandant(mandant)
    tf = read_text_file(path)
    parsed = parse_usr02(tf, fmt)
    records, norm = normalize_rows(parsed.rows)
    warnings = list(parsed.warnings) + norm.warnings
    if tf.decode_errors:
        warnings.append(f"{tf.decode_errors} invalid byte sequence(s) kept as \\xNN escapes")

    has_mandt = any(r.mandt for r in records)
    if not has_mandt:
        if mandant is None:
            raise ImportFailure("this export has no MANDT column: --mandant is required")
        for r in records:
            r.fields["MANDT"] = mandant
    total = len(records)
    if parsed.announced_count is not None and parsed.announced_count != total:
        warnings.append(f"header announces {parsed.announced_count} entries, {total} parsed")
    if parsed.skipped:
        warnings.append(f"{parsed.skipped} malformed record(s) skipped")
    weird = [r.bname for r in records if has_control_chars(r.bname)]
    if weird:
        sample = ", ".join(printable(b) for b in weird[:3])
        warnings.append(
            f"{len(weird)} account name(s) contain control characters (corrupted entries?): {sample}"
            + (" ..." if len(weird) > 3 else "")
        )

    groups: dict[str, list[UserRecord]] = defaultdict(list)
    for r in records:
        groups[r.mandt].append(r)
    if mandant is not None and has_mandt:
        if mandant not in groups:
            raise ImportFailure(f"client {mandant} not found in file (found: {', '.join(sorted(groups))})")
        dropped = total - len(groups[mandant])
        if dropped:
            warnings.append(f"--mandant {mandant}: {dropped} row(s) of other clients ignored")
        groups = {mandant: groups[mandant]}
    elif len(groups) > 1:
        warnings.append(
            f"{len(groups)} clients in file ({', '.join(sorted(groups))}): one snapshot per client"
        )

    system_id = db.find_system(conn, sid, label)
    same_file = [
        dict(r)
        for r in conn.execute(
            "SELECT i.id, i.mandt, i.imported_at, s.sid, s.label FROM imports i "
            "JOIN systems s ON s.id = i.system_id WHERE i.file_sha256 = ? ORDER BY i.id",
            (tf.sha256,),
        )
    ]
    plans: list[ImportPlan] = []
    for mandt, recs in sorted(groups.items()):
        plan_warnings: list[str] = []
        seen: dict[str, int] = {}
        unique: list[UserRecord] = []
        for r in recs:
            n = seen.get(r.bname, 0) + 1
            seen[r.bname] = n
            if n > 1:
                # (MANDT, BNAME) is USR02's primary key: a duplicate means a corrupted export or an
                # anonymization collision. Keep the row, renamed with a suffix SAP cannot produce.
                original = r.bname
                r.fields["BNAME"] = f"{original}{DUP_SUFFIX.format(n=n)}"
                plan_warnings.append(
                    f"duplicate account {printable(original)!r} in client {mandt} (impossible in a real"
                    f" USR02): occurrence {n} kept as {printable(r.bname)!r}"
                )
            unique.append(r)
        hashes: list[HashRow] = []
        notes: dict[str, int] = defaultdict(int)
        for r in unique:
            rows, n = classify(r)
            hashes.extend(rows)
            for note in n:
                notes[note] += 1
        for note, count in sorted(notes.items()):
            plan_warnings.append(f"{count} account(s): {note}")
        flag_counts: dict[str, int] = defaultdict(int)
        anomaly_counts: dict[str, int] = defaultdict(int)
        for r in unique:
            for flag in name_flags(r.bname):
                flag_counts[flag] += 1
            for a in r.anomalies:
                anomaly_counts[a] += 1
        rows_sha = hashlib.sha256("\n".join(sorted(r.fingerprint() for r in unique)).encode()).hexdigest()
        identical = None
        previous = None
        old_view = None
        if system_id is not None:
            row = conn.execute(
                "SELECT id, imported_at, source_name FROM imports "
                "WHERE system_id = ? AND mandt = ? AND rows_sha256 = ? ORDER BY id DESC LIMIT 1",
                (system_id, mandt, rows_sha),
            ).fetchone()
            identical = dict(row) if row else None
            previous = latest_import(conn, system_id, mandt)
            if previous:
                old_view = load_snapshot(conn, previous["id"])
        diff = compute_diff(old_view, _view_from_records(unique, hashes), previous)
        plans.append(
            ImportPlan(
                sid=sid,
                label=label,
                mandt=mandt,
                source=Path(path),
                file_sha256=tf.sha256,
                rows_sha256=rows_sha,
                format=parsed.format,
                encoding=tf.encoding,
                records=unique,
                hashes=hashes,
                announced_count=parsed.announced_count,
                file_rows=total,
                file_warnings=warnings,
                warnings=plan_warnings,
                diff=diff,
                lookalikes=lookalike_groups(r.bname for r in unique),
                name_flags=dict(flag_counts),
                anomalies=dict(anomaly_counts),
                identical_to=identical,
                same_file_as=[s for s in same_file if not (s["sid"] == sid and s["mandt"] == mandt)],
            )
        )
    return plans


def apply_import(conn: sqlite3.Connection, plan: ImportPlan) -> int:
    """Write the snapshot. Returns the new import id."""
    with conn:
        system_id = db.get_or_create_system(conn, plan.sid, plan.label)
        cur = conn.execute(
            "INSERT INTO imports(system_id, mandt, source_name, source_path, file_sha256, rows_sha256,"
            " format, encoding, row_count, announced_count, imported_at, warnings)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                system_id,
                plan.mandt,
                plan.source.name,
                str(plan.source.resolve()),
                plan.file_sha256,
                plan.rows_sha256,
                plan.format,
                plan.encoding,
                plan.row_count,
                plan.announced_count,
                db.now_iso(),
                json.dumps(plan.file_warnings + plan.warnings, ensure_ascii=False),
            ),
        )
        import_id = int(cur.lastrowid)  # type: ignore[arg-type]
        cols = [f.lower() for f in USER_FIELDS]
        conn.executemany(
            f"INSERT INTO users(import_id, {', '.join(cols)}, anomalies, row_sha256) "
            f"VALUES (?, {', '.join('?' for _ in cols)}, ?, ?)",
            [
                (
                    import_id,
                    *(r.fields.get(f) for f in USER_FIELDS),
                    json.dumps(r.anomalies, ensure_ascii=False) if r.anomalies else None,
                    r.fingerprint(),
                )
                for r in plan.records
            ],
        )
        conn.executemany(
            "INSERT INTO hashes(import_id, bname, kind, slot, variant, value, role, is_reference, codv,"
            " changed_on)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    import_id,
                    h.bname,
                    h.kind.value,
                    h.slot,
                    h.variant,
                    h.value,
                    h.role.value,
                    int(h.is_reference),
                    h.codv,
                    h.changed_on,
                )
                for h in plan.hashes
            ],
        )
    return import_id


def diff_imports(conn: sqlite3.Connection, from_id: int, to_id: int) -> Diff:
    prev = conn.execute("SELECT * FROM imports WHERE id = ?", (from_id,)).fetchone()
    cur = conn.execute("SELECT * FROM imports WHERE id = ?", (to_id,)).fetchone()
    if prev is None or cur is None:
        raise ImportFailure(f"unknown import id ({from_id if prev is None else to_id})")
    return compute_diff(load_snapshot(conn, from_id), load_snapshot(conn, to_id), dict(prev))
