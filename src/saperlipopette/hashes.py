"""Hash logic: which hash is the reference for a given CODVN, hash roles and account status.

CODVN (code version) tells which hash the kernel checks at logon:

=====  ===================================  ===============
CODVN  hashes present                       reference
=====  ===================================  ===============
A-E    BCODE                                BCODE
F      PASSCODE                             PASSCODE
G      BCODE + PASSCODE                     PASSCODE
H      PWDSALTEDHASH                        PWDSALTEDHASH
I      BCODE + PASSCODE + PWDSALTEDHASH     PWDSALTEDHASH
X      none (password logon disabled)       --
=====  ===================================  ===============
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum

from saperlipopette.records import UserRecord


class Kind(str, Enum):
    BCODE = "bcode"
    PASSCODE = "passcode"
    PWDSALTEDHASH = "pwdsaltedhash"
    OCOD = "ocod"
    USH02 = "ush02"


class Role(str, Enum):
    REFERENCE = "reference"  # the hash checked at logon
    SUPPORT = "support"  # weaker hash of the same password (escalation)
    STALE = "stale"  # leftover inconsistent with CODVN: an OLD password (still worth cracking)
    HISTORY = "history"  # OCOD1..5 / USH02: previous passwords
    EMPTY = "empty"  # expected column present but empty


class Status(str, Enum):
    CRACKED = "cracked"
    PARTIAL = "partial"
    TO_CRACK = "to_crack"
    PASSWORD_DISABLED = "password_disabled"
    NA = "no hash"


STATUSES = tuple(s.value for s in Status)
ROLES = tuple(r.value for r in Role)

LEGACY_BCODE = frozenset("ACDE")  # BCODE code versions other than B (not guaranteed in hashcat 7700)
BCODE_REF = frozenset("ABCDE")
PASSCODE_REF = frozenset("FG")
SALTED_REF = frozenset("HI")

_SALTED_RE = re.compile(r"^\{(?P<scheme>x-is[^,}]*)\s*,\s*(?P<iter>\d+)\s*\}")


def salted_variant(value: str) -> str:
    """``{x-issha, 1024}...`` -> ``x-issha-1024``; ``{x-isSHA512, 15000}...`` -> ``x-issha512-15000``."""
    m = _SALTED_RE.match(value)
    if not m:
        return "unknown"
    return f"{m.group('scheme').strip().lower()}-{m.group('iter')}"


def bcode_variant(codv: str | None) -> str:
    c = (codv or "").upper()
    return c if c in LEGACY_BCODE else "B"


def reference_kind(codvn: str) -> Kind | None:
    c = (codvn or "").upper()
    if c in BCODE_REF:
        return Kind.BCODE
    if c in PASSCODE_REF:
        return Kind.PASSCODE
    if c in SALTED_REF:
        return Kind.PWDSALTEDHASH
    return None


def role_for(kind: Kind, codvn: str) -> Role:
    """Role of a non-empty main hash given the account CODVN."""
    c = (codvn or "").upper()
    if kind == Kind.BCODE:
        if c in BCODE_REF:
            return Role.REFERENCE
        return Role.SUPPORT if c in ("G", "I") else Role.STALE
    if kind == Kind.PASSCODE:
        if c in PASSCODE_REF:
            return Role.REFERENCE
        return Role.SUPPORT if c == "I" else Role.STALE
    if kind == Kind.PWDSALTEDHASH:
        return Role.REFERENCE if c in SALTED_REF else Role.STALE
    return Role.HISTORY


@dataclass(slots=True, frozen=True)
class HashRow:
    bname: str
    kind: Kind
    slot: int  # 0 for main hashes, 1..5 for OCODn
    variant: str
    value: str
    role: Role
    codv: str | None = None
    changed_on: str | None = None  # BCDAn for OCODn

    @property
    def is_reference(self) -> bool:
        return self.role == Role.REFERENCE


def classify(record: UserRecord) -> tuple[list[HashRow], list[str]]:
    """Return the hashes of an account with their role, plus anomalies (unknown CODVN...)."""
    f = record.fields
    codvn = record.codvn
    rows: list[HashRow] = []
    notes: list[str] = []
    ref = reference_kind(codvn)
    unknown_codvn = codvn not in ("X",) and ref is None
    if unknown_codvn:
        notes.append(f"unknown CODVN {codvn!r}")
    mains = [
        (Kind.BCODE, f.get("BCODE") or ""),
        (Kind.PASSCODE, f.get("PASSCODE") or ""),
        (Kind.PWDSALTEDHASH, f.get("PWDSALTEDHASH") or ""),
    ]
    # Unknown CODVN: the strongest non-empty hash is assumed to be the reference.
    fallback_ref = next((k for k, v in reversed(mains) if v), None) if unknown_codvn else None
    for kind, value in mains:
        if kind == Kind.BCODE:
            variant = bcode_variant(codvn)
        elif kind == Kind.PASSCODE:
            variant = "F"
        else:
            variant = salted_variant(value) if value else "-"
        if not value:
            if kind == ref:
                rows.append(HashRow(record.bname, kind, 0, variant, "", Role.EMPTY))
            continue
        if unknown_codvn:
            role = Role.REFERENCE if kind == fallback_ref else Role.STALE
        else:
            role = role_for(kind, codvn)
        rows.append(HashRow(record.bname, kind, 0, variant, value, role))
    for slot, ocod, bcda, codv in record.history():
        rows.append(
            HashRow(record.bname, Kind.OCOD, slot, bcode_variant(codv), ocod, Role.HISTORY, codv, bcda)
        )
    return rows, notes


@dataclass(slots=True, frozen=True)
class AccountStatus:
    status: Status
    password: str | None = None
    via: Kind | None = None  # hash whose crack gives the password
    known_prefix: str | None = None  # partial: first 8 chars (upper) from BCODE


CrackLookup = Callable[[Kind, str], str | None]


def account_status(codvn: str, hashes: Iterable[HashRow], cracked: CrackLookup) -> AccountStatus:
    """Compute the account status. ``cracked(kind, value)`` returns the password or ``None``."""
    c = (codvn or "").upper()
    if c == "X":
        return AccountStatus(Status.PASSWORD_DISABLED)
    # An account can hold several hashes of one kind (reference + history/stale): pick by role,
    # never by kind alone, so an added history hash can't shadow the real reference.
    main = [h for h in hashes if h.slot == 0 and h.value]

    def pick(kind: Kind, *roles: Role) -> HashRow | None:
        return next((h for h in main if h.kind == kind and h.role in roles), None)

    ref = next((h for h in main if h.role == Role.REFERENCE), None)
    if ref is None:
        return AccountStatus(Status.NA)
    pwd = cracked(ref.kind, ref.value)
    if pwd is not None:
        return AccountStatus(Status.CRACKED, pwd, ref.kind)
    # CODVN I: the PASSCODE is a *support* hash of the current password. Cracking it yields a
    # candidate for the real reference (PWDSALTEDHASH) but does not prove the account; let
    # hashcat/john confirm it on the reference (wordlist escalate re-emits the candidate). Until
    # the PWDSALTEDHASH itself is cracked, it stays a lead -> partial. (CODVN G: the PASSCODE is
    # the reference, so it is already handled as CRACKED above.)
    if c == "I":
        passcode = pick(Kind.PASSCODE, Role.SUPPORT)
        if passcode:
            pwd = cracked(Kind.PASSCODE, passcode.value)
            if pwd is not None:
                return AccountStatus(Status.PARTIAL, pwd, Kind.PASSCODE)
    bcode = pick(Kind.BCODE, Role.SUPPORT)
    if bcode:
        pwd = cracked(Kind.BCODE, bcode.value)
        if pwd is not None:
            return AccountStatus(Status.PARTIAL, None, Kind.BCODE, known_prefix=pwd.upper())
    return AccountStatus(Status.TO_CRACK)
