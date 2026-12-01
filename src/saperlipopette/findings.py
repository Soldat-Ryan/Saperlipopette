"""Security findings computed from the current snapshots, cracks and SUIM rights."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta

from saperlipopette.defaults import STANDARD_ACCOUNTS, defaults_for, matched_default
from saperlipopette.hashes import Kind, Status
from saperlipopette.i18n import FINDINGS_FR, anomaly_label, norm_lang
from saperlipopette.names import lookalike_groups
from saperlipopette.params import policy_for, policy_weaknesses
from saperlipopette.sapcrypt import is_salted_hash
from saperlipopette.scoring import ScoredUser, compute_scores
from saperlipopette.textio import has_control_chars, printable

WEAK_REFERENCE_CODVN = frozenset("ABCDEFG")  # reference hash is BCODE or PASSCODE (not salted)
DEFAULT_INACTIVE_DAYS = 365


@dataclass(slots=True)
class Finding:
    key: str
    severity: str  # critical | high | medium | info
    title: str
    count: int
    items: list[str] = field(default_factory=list)  # short "SID/MANDT BNAME ..." lines
    note: str = ""
    owasp: str = ""  # related OWASP SAP Pentest Playbook page (title)
    owasp_url: str = ""


def _label(su: ScoredUser) -> str:
    u = su.user
    return f"{u.sid}/{u.mandt} {printable(u.bname)}"


def _downwards_compat(conn: sqlite3.Connection, sid: str | None, scored: list[ScoredUser]) -> str | None:
    """Best-effort read of login/password_downwards_compatibility, or None if params weren't imported."""
    the_sid = sid or (scored[0].user.sid if scored else None)
    if not the_sid:
        return None
    from saperlipopette.params import policy_for

    try:
        return policy_for(conn, the_sid).get("login/password_downwards_compatibility")
    except Exception:
        return None


_OWASP_BASE = (
    "https://github.com/SecuritySilverbacks/sap-pentest-playbook/blob/main/content/"
    "SAP_ABAP_Platform/known_attack_vectors/"
)
_OWASP_REFS = {
    "default_password_in_use": ("Default SAP Users and Passwords", "default_credentials.md"),
    "default_accounts": ("Default SAP Users and Passwords", "default_credentials.md"),
    "weak_codvn": ("Elevating privileges via cracking password hashes", "password_hashes.md"),
    "legacy_only_hash": ("Elevating privileges via cracking password hashes", "password_hashes.md"),
    "reused_passwords": ("Elevating privileges via cracking password hashes", "password_hashes.md"),
    "compromised_critical": (
        "Critical Authorizations & Privilege Hunting",
        "critical_authorizations_and_sod.md",
    ),
}


def compute_findings(
    conn: sqlite3.Connection,
    sid: str | None = None,
    mandt: str | None = None,
    today: date | None = None,
    inactive_days: int = DEFAULT_INACTIVE_DAYS,
    max_items: int = 50,
    lang: str = "en",
) -> list[Finding]:
    today = today or date.today()
    scored = compute_scores(conn, sid, mandt, today)
    findings: list[Finding] = []

    def add(key: str, severity: str, title: str, items: list[str], note: str = "") -> None:
        if items:
            findings.append(Finding(key, severity, title, len(items), items[:max_items], note))

    # Offline default-password check (hashes live in the hashes list), computed once.
    def _salted(view: object) -> str:
        return next((h.value for h in view.hashes if is_salted_hash(h.value)), "")

    def _kind_value(view: object, kind: Kind) -> str:
        return next((h.value for h in view.hashes if h.kind == kind and h.value), "")

    default_pw = {
        id(s): matched_default(
            s.user.bname, _salted(s.user), _kind_value(s.user, Kind.PASSCODE), _kind_value(s.user, Kind.BCODE)
        )
        for s in scored
    }

    # 0. Accounts still using a known default password (no cracking needed).
    on_default = [f'{_label(s)} (default "{default_pw[id(s)]}")' for s in scored if default_pw[id(s)]]
    add(
        "default_password_in_use",
        "critical",
        "Accounts still using a known default password",
        on_default,
        "Offline check against SAP's published default passwords (BCODE/PASSCODE/PWDSALTEDHASH); usable now.",
    )

    # 1. Compromised accounts with critical transactions.
    crit = [f"{_label(s)} [score {s.score:g}] -> {', '.join(sorted(s.critical))}"
            for s in scored if s.exploitable and s.critical]  # fmt: skip
    add(
        "compromised_critical",
        "critical",
        "Compromised accounts holding critical transactions",
        crit,
        (
            "Impact / prioritisation indicator: these compromised accounts can run critical "
            "transactions (largest blast radius). The baseline fix - reset every password and "
            "enforce the policy - still applies to all accounts, not only these."
        ),
    )

    # 2. Default/standard accounts active or cracked.
    defaults = []
    for s in scored:
        if s.user.bname.strip() in STANDARD_ACCOUNTS:
            known_default = default_pw[id(s)] is not None or (
                s.user.status.status == Status.CRACKED
                and s.user.status.password in defaults_for(s.user.bname.strip(), s.user.mandt)
            )
            if s.usable or s.user.status.status == Status.CRACKED:
                tag = (
                    "DEFAULT PASSWORD"
                    if known_default
                    else ("cracked" if s.user.status.status == Status.CRACKED else "usable")
                )
                defaults.append(f"{_label(s)} ({tag})")
    add("default_accounts", "high", "Standard SAP accounts active or cracked", defaults)

    # 3. Accounts whose reference hash is still BCODE/PASSCODE (downwards compatibility).
    weak = [f"{_label(s)} (CODVN {s.user.fields.get('CODVN')})"
            for s in scored if (s.user.fields.get("CODVN") or "") in WEAK_REFERENCE_CODVN]  # fmt: skip
    add(
        "weak_codvn",
        "high",
        "Accounts still using a BCODE/PASSCODE reference hash",
        weak,
        "login/password_downwards_compatibility keeps weak hashes crackable.",
    )

    # 3b. Accounts with NO modern salted hash: they rely only on BCODE/PASSCODE. Whether those are
    # actually usable for logon depends on login/password_downwards_compatibility.
    dc = _downwards_compat(conn, sid, scored)
    legacy = []
    for s in scored:
        kinds = {h.kind for h in s.user.hashes if h.value and h.kind != Kind.OCOD}
        if Kind.PWDSALTEDHASH in kinds or not kinds:
            continue  # has a modern hash, or no hash at all (handled elsewhere)
        fmts = "+".join(k.value.upper() for k in (Kind.BCODE, Kind.PASSCODE) if k in kinds)
        legacy.append(f"{_label(s)} ({fmts})")
    if dc == "0":
        note = (
            "login/password_downwards_compatibility=0: these legacy hashes are NOT used for "
            "logon (modern hash/SSO only)."
        )
    elif dc is None:
        note = "Usability depends on login/password_downwards_compatibility (param not imported)."
    else:
        note = (
            f"login/password_downwards_compatibility={dc}: these legacy hashes are still accepted for logon."
        )
    add("legacy_only_hash", "high", "Accounts with only a legacy BCODE/PASSCODE hash", legacy, note)

    # 3c. Accounts that MAY be unusable under the password policy (possibility, not assertion).
    policy_flagged = [f"{_label(s)}: {s.user.policy_notes[0]}" for s in scored if s.user.policy_notes]
    add(
        "policy_unusable",
        "info",
        "Accounts possibly unusable under the password policy",
        policy_flagged,
        "Potential only - depends on kernel version and re-hashing at logon; verify before relying on it.",
    )

    # 4. Reused passwords (across accounts and SIDs).
    by_pw: dict[str, list[ScoredUser]] = defaultdict(list)
    for s in scored:
        if s.user.status.status == Status.CRACKED and s.user.status.password:
            by_pw[s.user.status.password].append(s)
    reused = []
    for group in by_pw.values():
        if len(group) > 1:
            sids = {g.user.sid for g in group}
            scope = "across SIDs" if len(sids) > 1 else "same SID"
            bysys: dict[tuple[str, str], list[str]] = {}
            for g in group[:12]:
                bysys.setdefault((g.user.sid, g.user.mandt), []).append(printable(g.user.bname))
            parts = "; ".join(f"{s}/{m} " + " ".join(n) for (s, m), n in bysys.items())
            extra = f" (+{len(group) - 12} more)" if len(group) > 12 else ""
            reused.append(f"{len(group)} accounts share a password ({scope}): {parts}{extra}")
    reused.sort(key=lambda x: -int(x.split()[0]))
    add("reused_passwords", "medium", "Passwords reused between accounts", reused)

    # 5. Inactive accounts (not locked, never-expired) past the threshold.
    cutoff = today - timedelta(days=inactive_days)
    inactive, never = [], []
    for s in scored:
        if not s.usable:
            continue
        trdat = s.user.fields.get("TRDAT")
        if not trdat:
            never.append(f"{_label(s)} (created {s.user.fields.get('ERDAT') or '?'})")
        elif date.fromisoformat(trdat) < cutoff:
            inactive.append(f"{_label(s)} (last logon {trdat})")
    add("inactive", "medium", f"Usable accounts inactive for over {inactive_days} days", inactive)
    add("never_logged_on", "medium", "Usable accounts that never logged on", never)

    # 6. Look-alike accounts (hidden-account technique).
    look = []
    groups_by_system: dict[tuple[str, str], list[str]] = defaultdict(list)
    for s in scored:
        groups_by_system[(s.user.sid, s.user.mandt)].append(s.user.bname)
    for (ssid, smandt), names in groups_by_system.items():
        for g in lookalike_groups(names):
            look.append(f"{ssid}/{smandt}: " + " <-> ".join(printable(n) for n in g))
    add(
        "lookalike",
        "high",
        "Look-alike accounts (read alike, distinct for SAP)",
        look,
        "A near-identical name with its own password is a classic hidden-account trick.",
    )

    # 7. Accounts with corrupted names (control characters).
    corrupt = [
        f"{s.user.sid}/{s.user.mandt}: {printable(s.user.bname)}"
        for s in scored
        if has_control_chars(s.user.bname)
    ]
    add(
        "corrupted_names",
        "info",
        "Accounts with control characters in their name",
        corrupt,
        "Not creatable via SU01: direct DB write or broken interface.",
    )

    # 8. Field-level data anomalies (malformed values, unknown codes, odd lock bits).
    anomaly_items = [
        f"{_label(s)} — " + "; ".join(anomaly_label(lang, a) for a in s.user.anomalies)
        for s in scored
        if s.user.anomalies
    ]
    add(
        "data_anomalies",
        "info",
        "Accounts with field-level data anomalies",
        anomaly_items,
        "Malformed or inconsistent USR02 values - possible direct DB writes or a broken export.",
    )

    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    # Password-policy hardening gaps (one item per weak parameter, per system).
    seen_sys: dict[tuple[str, str], None] = {}
    for sc in scored:
        seen_sys.setdefault((sc.user.sid, sc.user.label or ""), None)
    weak_policy = []
    for psid, plabel in seen_sys:
        for name, note in policy_weaknesses(policy_for(conn, psid, plabel)):
            weak_policy.append(f"{psid}: {name} - {note}")
    add(
        "weak_password_policy",
        "high",
        "Weak password-policy parameters",
        weak_policy,
        "Hardening gaps in the imported login/* profile parameters (see the Password policy section).",
    )

    for f in findings:
        ref = _OWASP_REFS.get(f.key)
        if ref:
            f.owasp, f.owasp_url = ref[0], _OWASP_BASE + ref[1]
    if norm_lang(lang) == "fr":
        for f in findings:
            tr = FINDINGS_FR.get(f.key)
            if tr:
                title, note = tr
                if title is not None:
                    f.title = title
                if note is not None:
                    f.note = note
            if f.key == "inactive":
                f.title = f"Comptes utilisables inactifs depuis plus de {inactive_days} jours"
            elif f.key == "legacy_only_hash":
                if dc == "0":
                    f.note = (
                        "login/password_downwards_compatibility=0 : ces hashs "
                        "legacy ne sont PAS utilis\u00e9s pour la connexion "
                        "(hash moderne / SSO uniquement)."
                    )
                elif dc is None:
                    f.note = (
                        "L\u2019utilisabilit\u00e9 d\u00e9pend de "
                        "login/password_downwards_compatibility "
                        "(param\u00e8tre non import\u00e9)."
                    )
                else:
                    f.note = (
                        f"login/password_downwards_compatibility={dc} : ces hashs legacy sont toujours "
                        "accept\u00e9s pour la connexion."
                    )
    findings.sort(key=lambda f: (order.get(f.severity, 9), -f.count))
    return findings
