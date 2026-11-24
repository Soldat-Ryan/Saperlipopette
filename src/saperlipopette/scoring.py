"""Exploitability and priority score, crossing accounts (USR02) with rights (SUIM)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import date

from saperlipopette import rights
from saperlipopette.account import reasons as account_reasons
from saperlipopette.config import Referential, load_referential
from saperlipopette.hashes import Status
from saperlipopette.queries import UserView, load_users

RFC_ONLY_TYPES = frozenset({"B", "C"})  # System / Communication: usable over RFC, not for dialog logon


@dataclass(slots=True)
class ScoredUser:
    user: UserView
    tcodes: set[str] = field(default_factory=set)
    critical: dict[str, str] = field(default_factory=dict)  # tcode -> severity
    usable: bool = False  # can log on at all (not locked/expired/ref/CODVN X)
    rfc_only: bool = False  # usable but only over RFC (type B/C)
    exploitable: bool = False  # usable AND password known
    score: float = 0.0

    @property
    def bname(self) -> str:
        return self.user.bname

    @property
    def max_severity(self) -> str | None:
        order = {"critical": 3, "high": 2, "medium": 1}
        return max(self.critical.values(), key=lambda s: order.get(s, 0)) if self.critical else None


def exploitability_reason(user: UserView, today: date | None = None) -> list[str]:
    """Why the account is not usable with a password (empty = usable). Adds the password reason."""
    out = account_reasons(user.fields, today)
    if user.status.status != Status.CRACKED:
        out.append("password not known")
    return out


def compute_scores(
    conn: sqlite3.Connection,
    sid: str | None = None,
    mandt: str | None = None,
    today: date | None = None,
    referential: Referential | None = None,
) -> list[ScoredUser]:
    ref = referential or load_referential()
    sw = ref.score.severity_weight
    tcodes = rights.account_tcodes(conn, sid, mandt)
    scored: list[ScoredUser] = []
    for u in load_users(conn, sid, mandt, today):
        user_tcodes = tcodes.get((u.sid, u.mandt, u.bname), set())
        critical = {tc: ref.severity(tc) for tc in user_tcodes if ref.is_critical(tc)}
        critical = {tc: sev for tc, sev in critical.items() if sev}
        usable = not account_reasons(u.fields, today)
        ustyp = u.fields.get("USTYP") or ""
        su = ScoredUser(
            user=u,
            tcodes=user_tcodes,
            critical=critical,
            usable=usable,
            rfc_only=usable and ustyp in RFC_ONLY_TYPES,
            exploitable=usable and u.status.status == Status.CRACKED,
        )
        # Multiplicative priority: exploitable x type x password-known x max critical severity.
        sev_factor = max((sw.get(s, 0) for s in critical.values()), default=1) or 1
        type_factor = ref.score.type_weight.get(ustyp, 0.6)
        pwd_factor = ref.score.password_known if u.status.status == Status.CRACKED else 1.0
        exp_factor = ref.score.exploitable if usable else 1.0
        su.score = round(sev_factor * type_factor * pwd_factor * exp_factor, 2)
        scored.append(su)
    scored.sort(key=lambda s: (-s.score, s.user.sid, s.user.mandt, s.bname))
    return scored
