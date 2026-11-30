"""Read side: current accounts with their computed status, and statistics."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from saperlipopette import account
from saperlipopette.columns import USER_FIELDS
from saperlipopette.hashes import AccountStatus, HashRow, Kind, Role, Status, account_status
from saperlipopette.names import lookalike_index, name_flags

STATUS_ORDER = {s: i for i, s in enumerate(
    [Status.CRACKED, Status.PARTIAL, Status.TO_CRACK, Status.PASSWORD_DISABLED, Status.NA]
)}  # fmt: skip
HIDDEN = "************"


def crack_family(kind: Kind | str) -> str:
    """OCOD history entries are BCODE hashes: they share the BCODE crack namespace."""
    k = Kind(kind)
    return Kind.BCODE.value if k == Kind.OCOD else k.value


def load_cracks(conn: sqlite3.Connection) -> dict[tuple[str, str], str]:
    return {(r["hash_kind"], r["hash_value"]): r["password"] for r in conn.execute("SELECT * FROM cracks")}


def load_crack_times(conn: sqlite3.Connection) -> dict[tuple[str, str], str]:
    """When each crack was imported, keyed like load_cracks. Lets a report flag newly-cracked accounts."""
    return {
        (r["hash_kind"], r["hash_value"]): r["imported_at"]
        for r in conn.execute("SELECT hash_kind, hash_value, imported_at FROM cracks")
    }


def _cracked_at(hs: list[HashRow], status: AccountStatus, times: dict[tuple[str, str], str]) -> str | None:
    """imported_at of the crack behind this account's password (None for default-pw / uncracked)."""
    if status.status != Status.CRACKED or status.via is None:
        return None
    fam = crack_family(status.via)
    ref = next((h for h in hs if h.kind == status.via and h.role == Role.REFERENCE and h.value), None)
    ref = ref or next((h for h in hs if h.kind == status.via and h.value), None)
    return times.get((fam, ref.value)) if ref else None


def default_password_cracks(bname: str, hashes: list[HashRow]) -> dict[tuple[str, str], str]:
    """Offline-known passwords for a standard account still on a SAP default, keyed like load_cracks.

    A default password is as good as cracked, so feeding these into the crack lookup makes the
    account count as cracked/exploitable in the status, pie and stats. Only the CURRENT hashes
    (slot 0) are checked - OCOD/history slots are previous passwords. Empty for non-standard names.
    """
    from saperlipopette.defaults import defaults_for
    from saperlipopette.sapcrypt import bcode_matches, is_salted_hash, issha_matches, passcode_matches

    candidates = defaults_for(bname.strip())
    if not candidates:
        return {}
    out: dict[tuple[str, str], str] = {}
    for h in hashes:
        if h.slot != 0 or not h.value:
            continue
        for pw in candidates:
            if h.kind == Kind.PWDSALTEDHASH and is_salted_hash(h.value):
                ok = issha_matches(pw, h.value)
            elif h.kind == Kind.PASSCODE:
                ok = passcode_matches(pw, bname, h.value)
            elif h.kind == Kind.BCODE:
                ok = bcode_matches(pw, bname, h.value)
            else:
                ok = False
            if ok:
                out[(crack_family(h.kind), h.value)] = pw
                break
    return out


def default_password_count(hashes: Iterable[HashRow]) -> int:
    """How many accounts in these hashes still use a known default password (offline check)."""
    from saperlipopette.defaults import matched_default

    by_bname: dict[str, dict[str, str]] = {}
    for h in hashes:
        if h.slot != 0 or not h.value:
            continue
        d = by_bname.setdefault(h.bname, {})
        if h.kind == Kind.PWDSALTEDHASH:
            d["salted"] = h.value
        elif h.kind == Kind.PASSCODE:
            d["passcode"] = h.value
        elif h.kind == Kind.BCODE:
            d["bcode"] = h.value
    return sum(
        1
        for bname, d in by_bname.items()
        if matched_default(bname, d.get("salted", ""), d.get("passcode", ""), d.get("bcode", ""))
    )


def mask_password(password: str | None, hide: bool) -> str:
    if not password:
        return ""
    return password[:3] + HIDDEN if hide else password


@dataclass(slots=True)
class UserView:
    import_id: int
    sid: str
    label: str
    mandt: str
    bname: str
    fields: dict[str, Any]
    hashes: list[HashRow]
    status: AccountStatus
    state: account.AccountState
    reasons: list[str] = field(default_factory=list)
    name_flags: list[str] = field(default_factory=list)
    lookalike_of: list[str] = field(default_factory=list)
    anomalies: list[str] = field(default_factory=list)  # field-level (see anomalies.py)
    policy_notes: list[str] = field(default_factory=list)  # possibly-unusable-under-policy (R22)
    cracked_at: str | None = None  # imported_at of the crack behind the current password (if any)

    @property
    def suspicious_name(self) -> bool:
        return bool(self.name_flags or self.lookalike_of)

    @property
    def unsafe_salt_reason(self) -> str:
        """Why this account's BCODE/PASSCODE can't be exported to hashcat/john (BNAME is the salt), or ''."""
        from saperlipopette.cracking import salt_is_safe

        if salt_is_safe(self.bname):
            return ""
        if not any(h.value and h.kind in (Kind.BCODE, Kind.PASSCODE) for h in self.hashes):
            return ""
        bn = self.bname
        if bn[:1] == " ":
            return "leading space in BNAME"
        if "$" in bn or ":" in bn:
            return "$ or : in BNAME"
        if any(not (0x21 <= ord(c) <= 0x7E) for c in bn):
            return "non-ASCII/control chars in BNAME"
        return "BNAME unusable as salt"

    @property
    def default_password(self) -> str | None:
        """The known default password this account still uses (offline check), or None."""
        from saperlipopette.defaults import matched_default

        cur = {h.kind: h.value for h in self.hashes if h.slot == 0 and h.value}
        return matched_default(
            self.bname,
            cur.get(Kind.PWDSALTEDHASH, ""),
            cur.get(Kind.PASSCODE, ""),
            cur.get(Kind.BCODE, ""),
        )

    @property
    def has_anomaly(self) -> bool:
        return self.suspicious_name or bool(self.anomalies)

    @property
    def reference(self) -> HashRow | None:
        return next((h for h in self.hashes if h.role == Role.REFERENCE), None)

    @property
    def system(self) -> str:
        return f"{self.sid} ({self.label})" if self.label else self.sid


def current_imports(conn: sqlite3.Connection, sid: str | None = None, mandt: str | None = None) -> list[dict]:
    sql = (
        "SELECT ci.*, s.sid, s.label FROM current_imports ci JOIN systems s ON s.id = ci.system_id WHERE 1=1"
    )
    args: list[Any] = []
    if sid:
        sql += " AND s.sid = ?"
        args.append(sid.upper())
    if mandt:
        sql += " AND ci.mandt = ?"
        args.append(str(mandt).zfill(3))
    return [dict(r) for r in conn.execute(sql + " ORDER BY s.sid, s.label, ci.mandt", args)]


def load_users(
    conn: sqlite3.Connection,
    sid: str | None = None,
    mandt: str | None = None,
    today: date | None = None,
    import_ids: Iterable[int] | None = None,
) -> list[UserView]:
    if import_ids is None:
        imports = current_imports(conn, sid, mandt)
    else:
        ids = list(import_ids)
        imports = [
            dict(r)
            for r in conn.execute(
                f"SELECT i.*, s.sid, s.label FROM imports i JOIN systems s ON s.id = i.system_id "
                f"WHERE i.id IN ({','.join('?' for _ in ids)})",
                ids,
            )
        ]
    cracks = load_cracks(conn)
    crack_times = load_crack_times(conn)
    policy_cache: dict[tuple[str, str], dict[str, str]] = {}

    def lookup(kind: Kind, value: str) -> str | None:
        return cracks.get((crack_family(kind), value))

    out: list[UserView] = []
    for imp in imports:
        key = (imp["sid"], imp["label"] or "")
        if key not in policy_cache:
            from saperlipopette.params import policy_for

            policy_cache[key] = policy_for(conn, imp["sid"], imp["label"] or "")
        hashes: dict[str, list[HashRow]] = defaultdict(list)
        for h in conn.execute(
            "SELECT * FROM hashes WHERE import_id = ? ORDER BY bname, kind, slot", (imp["id"],)
        ):
            hashes[h["bname"]].append(
                HashRow(
                    h["bname"], Kind(h["kind"]), h["slot"], h["variant"], h["value"], Role(h["role"]),
                    h["codv"], h["changed_on"],
                )
            )  # fmt: skip
        rows = conn.execute("SELECT * FROM users WHERE import_id = ? ORDER BY bname", (imp["id"],)).fetchall()
        twins = lookalike_index(r["bname"] for r in rows)
        for row in rows:
            f = {k: row[k.lower()] for k in USER_FIELDS}
            hs = hashes.get(row["bname"], [])
            cracks.update(default_password_cracks(row["bname"], hs))  # default pw == known pw
            st = account_status(f.get("CODVN") or "", hs, lookup)
            out.append(
                UserView(
                    import_id=imp["id"],
                    sid=imp["sid"],
                    label=imp["label"],
                    mandt=imp["mandt"],
                    bname=row["bname"],
                    fields=f,
                    hashes=hs,
                    status=st,
                    state=account.account_state(f, today),
                    reasons=account.reasons(f, today),
                    name_flags=name_flags(row["bname"]),
                    lookalike_of=twins.get(row["bname"], []),
                    anomalies=json.loads(row["anomalies"]) if row["anomalies"] else [],
                    policy_notes=_policy_notes(f, hs, policy_cache[key], today),
                    cracked_at=_cracked_at(hs, st, crack_times),
                )
            )
    return out


def _policy_notes(fields: dict, hashes: list[HashRow], policy: dict, today: date | None) -> list[str]:
    from saperlipopette.policy import policy_notes

    return policy_notes(fields, fields.get("CODVN") or "", hashes, policy, today)


def filter_users(
    users: Iterable[UserView],
    active_only: bool = False,
    dialog_only: bool = False,
    pwned_only: bool = False,
    statuses: Iterable[str] | None = None,
    suspicious_names: bool = False,
    anomalies: bool = False,
    unsafe_salt: bool = False,
    bnames: Iterable[str] | None = None,
) -> list[UserView]:
    wanted = {Status(s) for s in statuses} if statuses else None
    out = []
    for u in users:
        if active_only and not u.state.active:
            continue
        if dialog_only and u.fields.get("USTYP") != "A":
            continue
        if pwned_only and u.status.status not in (Status.CRACKED, Status.PARTIAL):
            continue
        if wanted and u.status.status not in wanted:
            continue
        if suspicious_names and not u.suspicious_name:
            continue
        if anomalies and not u.has_anomaly:
            continue
        if unsafe_salt and not u.unsafe_salt_reason:
            continue
        if bnames and not any(b.lower() in u.bname.lower() for b in bnames):
            continue
        out.append(u)
    # look-alikes first: the most valuable oddity in a pentest
    out.sort(
        key=lambda u: (u.sid, u.label, u.mandt, not u.lookalike_of, STATUS_ORDER[u.status.status], u.bname)
    )
    return out


@dataclass(slots=True)
class SystemStats:
    sid: str
    label: str
    mandt: str
    import_id: int
    imported_at: str
    source_name: str
    accounts: int = 0
    active: int = 0
    locked: int = 0
    expired: int = 0
    not_yet_valid: int = 0
    lookalikes: int = 0  # accounts that read like another one
    suspicious_names: int = 0
    with_anomalies: int = 0  # accounts with a field-level anomaly
    anomalies: Counter = field(default_factory=Counter)
    by_type: Counter = field(default_factory=Counter)
    by_codvn: Counter = field(default_factory=Counter)
    by_status: Counter = field(default_factory=Counter)
    # accounts grouped by the exact set of current password hashes they hold ("BCODE+PWDSALTEDHASH",
    # "PWDSALTEDHASH", "none", ...) — whatever actually exists, not the CODVN-canonical combination.
    by_hash_combo: Counter = field(default_factory=Counter)
    # (kind, variant, role) -> [total, cracked]
    hashes: dict[tuple[str, str, str], list[int]] = field(default_factory=dict)


# Current-password hash kinds, in a fixed order for stable combination labels. OCOD/USH02 history
# slots are previous passwords and are excluded; the combination reflects the current hashes only.
_COMBO_ORDER = (Kind.BCODE, Kind.PASSCODE, Kind.PWDSALTEDHASH)


def hash_combo_label(hashes: list[HashRow]) -> str:
    """Current password hashes held, e.g. 'BCODE only', 'BCODE+PWDSALTEDHASH' or 'no hash'."""
    present = {h.kind for h in hashes if h.slot == 0 and h.value and h.kind in _COMBO_ORDER}
    parts = [k.value.upper() for k in _COMBO_ORDER if k in present]
    if not parts:
        return "no hash"
    if len(parts) == 1:
        return f"{parts[0]} only"
    return "+".join(parts)


def compute_stats(
    conn: sqlite3.Connection, sid: str | None = None, mandt: str | None = None
) -> list[SystemStats]:
    cracks = load_cracks(conn)
    imports = {i["id"]: i for i in current_imports(conn, sid, mandt)}
    stats: dict[int, SystemStats] = {
        iid: SystemStats(i["sid"], i["label"], i["mandt"], iid, i["imported_at"], i["source_name"])
        for iid, i in imports.items()
    }
    for u in load_users(conn, sid, mandt):
        s = stats[u.import_id]
        s.accounts += 1
        s.active += u.state.active
        s.locked += u.state.locked
        s.expired += u.state.validity == "expired"
        s.not_yet_valid += u.state.validity == "not yet valid"
        s.lookalikes += bool(u.lookalike_of)
        s.suspicious_names += u.suspicious_name
        s.with_anomalies += bool(u.anomalies)
        s.anomalies.update(u.anomalies)
        s.by_type[u.state.user_type] += 1
        s.by_codvn[u.fields.get("CODVN") or "-"] += 1
        s.by_status[u.status.status.value] += 1
        s.by_hash_combo[hash_combo_label(u.hashes)] += 1
        for h in u.hashes:
            if not h.value:
                continue
            key = (h.kind.value, h.variant, h.role.value)
            cell = s.hashes.setdefault(key, [0, 0])
            cell[0] += 1
            cell[1] += (crack_family(h.kind), h.value) in cracks
    return list(stats.values())
