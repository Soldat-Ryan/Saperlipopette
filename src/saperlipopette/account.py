"""Account state: UFLAG lock bits, validity period (GLTGV/GLTGB), user type."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Any

USER_TYPES = {
    "A": "Dialog",
    "B": "System",
    "C": "Communication",
    "S": "Service",
    "L": "Reference",
}

LOCK_BITS = {
    1: "SAP BC",
    32: "admin (global/CUA)",
    64: "admin (local)",
    128: "failed logons",
}


def user_type_label(ustyp: str | None) -> str:
    if not ustyp:
        return "-"
    return USER_TYPES.get(ustyp, f"unknown ({ustyp})")


def decode_uflag(uflag: int | None) -> list[str]:
    """Decode the UFLAG bit field. 0 = unlocked; bits are cumulative (192 = admin (local) + failed logons)."""
    if not uflag:
        return []
    out = [label for bit, label in LOCK_BITS.items() if uflag & bit]
    rest = uflag & ~sum(LOCK_BITS)
    if rest:
        out.append(f"unknown bits {rest}")
    return out


def _d(value: str | None) -> date | None:
    return date.fromisoformat(value) if value else None


@dataclass(slots=True, frozen=True)
class AccountState:
    locked: bool
    lock_reasons: tuple[str, ...]
    validity: str  # "valid" | "expired" | "not yet valid"
    user_type: str

    @property
    def active(self) -> bool:
        """Not locked and inside its validity period."""
        return not self.locked and self.validity == "valid"


def account_state(fields: dict[str, Any], today: date | None = None) -> AccountState:
    today = today or date.today()
    uflag = fields.get("UFLAG")
    reasons = tuple(decode_uflag(uflag))
    gltgv, gltgb = _d(fields.get("GLTGV")), _d(fields.get("GLTGB"))
    if gltgv and today < gltgv:
        validity = "not yet valid"
    elif gltgb and today > gltgb:
        validity = "expired"
    else:
        validity = "valid"
    return AccountState(bool(uflag), reasons, validity, user_type_label(fields.get("USTYP")))


def lock_label(fields: dict[str, Any]) -> str:
    uflag = fields.get("UFLAG")
    if not uflag:
        return "unlocked"
    return f"locked ({uflag}: {', '.join(decode_uflag(uflag))})"


def reasons(fields: dict[str, Any], today: date | None = None) -> list[str]:
    """Reasons why the account cannot be used with a password (empty list = usable)."""
    st = account_state(fields, today)
    out: list[str] = []
    if (fields.get("CODVN") or "") == "X":
        out.append("password logon disabled (CODVN X)")
    if st.locked:
        out.append(lock_label(fields))
    if st.validity != "valid":
        out.append(st.validity)
    if fields.get("USTYP") == "L":
        out.append("reference user")
    return out
