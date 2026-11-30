"""Shared data assembly for the Excel and HTML reports (format-agnostic)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import date

from saperlipopette import i18n
from saperlipopette.findings import Finding, compute_findings
from saperlipopette.hashes import Kind, Status
from saperlipopette.params import policy_for
from saperlipopette.queries import SystemStats, compute_stats, mask_password
from saperlipopette.scoring import ScoredUser, compute_scores


def _reference_label(ref) -> str:
    """Compact, upper-case reference-hash label, e.g. 'BCODE B', 'PASSCODE F', 'X-ISSHA-1024'."""
    if ref.kind == Kind.PWDSALTEDHASH:
        return ref.variant.upper()
    return f"{ref.kind.value.upper()} {ref.variant.upper()}"


DETAIL_COLUMNS = [
    "SID",
    "Client",
    "BNAME",
    "Type",
    "Status",
    "Score",
    "Exploitable",
    "Password",
    "CODVN",
    "Reference hash",
    "Critical TCODES",
    "Lock",
    "Validity",
    "Last logon",
    "Reason",
    "Cracked",
]


@dataclass(slots=True)
class ReportData:
    generated_at: str
    stats: list[SystemStats]
    scored: list[ScoredUser]
    findings: list[Finding]
    hide_pwd: bool = False
    systems: list[tuple[str, str]] = field(default_factory=list)  # (sid, mandt) in order
    since: str | None = None
    policies: dict[str, dict[str, str]] = field(default_factory=dict)
    lang: str = "en"

    def rows_for(self, sid: str, mandt: str) -> list[list[str]]:
        out = []
        for s in self.scored:
            u = s.user
            if u.sid != sid or u.mandt != mandt:
                continue
            st = u.status
            ref = u.reference
            exploit = "yes" if s.exploitable else ("RFC only" if s.rfc_only else "no")
            out.append([
                u.sid, u.mandt, u.bname, u.state.user_type, st.status.value, f"{s.score:g}", exploit,
                mask_password(st.password, self.hide_pwd) if st.password else "",
                u.fields.get("CODVN") or "", _reference_label(ref) if ref else "",
                ", ".join(sorted(s.critical)), "locked" if u.state.locked else "unlocked",
                u.state.validity, u.fields.get("TRDAT") or "",
                "; ".join(i18n.account_reason(self.lang, r) for r in u.reasons),
                (u.cracked_at or "")[:10],
            ])  # fmt: skip
        return out

    @property
    def total_accounts(self) -> int:
        return sum(s.accounts for s in self.stats)

    @property
    def total_cracked(self) -> int:
        return sum(1 for s in self.scored if s.user.status.status == Status.CRACKED)

    @property
    def total_exploitable(self) -> int:
        return sum(1 for s in self.scored if s.exploitable)


def assemble(
    conn: sqlite3.Connection,
    sid: str | None = None,
    mandt: str | None = None,
    today: date | None = None,
    hide_pwd: bool = False,
    max_items: int = 100_000,
    lang: str = "en",
) -> ReportData:
    from saperlipopette.db import now_iso

    # NEW marking is automatic: the accounts cracked by the most recent potfile import.
    since = conn.execute("SELECT MAX(imported_at) FROM cracks").fetchone()[0]
    stats = compute_stats(conn, sid, mandt)
    scored = compute_scores(conn, sid, mandt, today)
    findings = compute_findings(conn, sid, mandt, today, max_items=max_items, lang=lang)
    systems = [(s.sid, s.mandt) for s in stats]
    policies: dict[str, dict[str, str]] = {}
    for st in stats:
        pol = policy_for(conn, st.sid, st.label or "")
        if pol:
            policies[st.sid] = pol
    return ReportData(now_iso(), stats, scored, findings, hide_pwd, systems, since, policies, lang)
