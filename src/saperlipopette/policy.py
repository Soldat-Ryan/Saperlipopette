"""Password-policy usability signals (R22): flag accounts that MAY be unusable under the policy.

These are *possibilities*, never assertions - exact behaviour depends on the kernel version and on
re-hashing at logon. Each note names the policy parameter it rests on, so it can be judged. Nothing
is produced when the parameters were not imported, or the dates/fields needed are missing.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from saperlipopette.hashes import HashRow, Kind
from saperlipopette.records import parse_date


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _date(value: Any) -> date | None:
    try:
        return parse_date(value) if value else None
    except ValueError:
        return None


def policy_notes(
    fields: dict[str, Any],
    codvn: str,
    hashes: list[HashRow],
    policy: dict[str, str],
    today: date | None = None,
) -> list[str]:
    """Reasons the account MAY not be usable given the password policy (empty if none/unknown)."""
    if not policy:
        return []
    today = today or date.today()
    notes: list[str] = []
    current = [h for h in hashes if h.slot == 0 and h.value]
    has_salted = any(h.kind == Kind.PWDSALTEDHASH for h in current)
    codvn = (codvn or "").strip().upper()

    # A legacy-only account cannot authenticate when the system no longer evaluates the weak hashes.
    dc = _int(policy.get("login/password_downwards_compatibility"))
    if dc == 0 and current and not has_salted and codvn != "X":
        notes.append(
            "possibly no password logon: only a legacy BCODE/PASSCODE hash while "
            "login/password_downwards_compatibility=0"
        )

    exp = _int(policy.get("login/password_expiration_time"))
    chg = _date(fields.get("PWDCHGDATE"))
    if exp and exp > 0 and chg and (today - chg).days > exp:
        notes.append(
            f"password possibly expired: changed {(today - chg).days}d ago "
            f"> login/password_expiration_time={exp}d"
        )

    init_idle = _int(policy.get("login/password_max_idle_initial"))
    if init_idle and init_idle > 0 and _int(fields.get("PWDINITIAL")):
        set_d = _date(fields.get("PWDSETDATE")) or _date(fields.get("PWDCHGDATE"))
        if set_d and (today - set_d).days > init_idle:
            notes.append(
                f"initial password possibly deactivated: set {(today - set_d).days}d ago "
                f"> login/password_max_idle_initial={init_idle}d"
            )

    prod_idle = _int(policy.get("login/password_max_idle_productive"))
    if prod_idle and prod_idle > 0 and not _int(fields.get("PWDINITIAL")):
        last = _date(fields.get("PWDLGNDATE")) or _date(fields.get("TRDAT"))
        if last and (today - last).days > prod_idle:
            notes.append(
                f"password possibly deactivated (idle): last logon {(today - last).days}d ago "
                f"> login/password_max_idle_productive={prod_idle}d"
            )
    return notes
