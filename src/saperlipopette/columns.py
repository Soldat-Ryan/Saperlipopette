"""USR02 columns: technical names and the label -> technical-name mapping used by the parsers.

Parsing is always done by column name, never by fixed position. A header cell resolves to a
technical name through, in order:

1. an exact technical name (``BNAME``), case-insensitive;
2. a truncated technical name, as SE17 prints them (``PWDST`` -> ``PWDSTATE``);
3. a GUI label (SE16N, ALV, CSV exports), FR or EN. Some labels are shared by several columns
   (``Initial Password`` is the heading of BCODE and OCOD1..5): they are consumed in USR02
   column order, which is the order SAP exports them in.

To support another language (DE...), add its labels to ``LABELS``.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

HISTORY_SLOTS = (1, 2, 3, 4, 5)

TECH_FIELDS: tuple[str, ...] = (
    "MANDT", "BNAME", "BCODE", "GLTGV", "GLTGB", "USTYP", "CLASS", "LOCNT", "UFLAG", "ACCNT",
    "ANAME", "ERDAT", "TRDAT", "LTIME",
    "OCOD1", "BCDA1", "CODV1", "OCOD2", "BCDA2", "CODV2", "OCOD3", "BCDA3", "CODV3",
    "OCOD4", "BCDA4", "CODV4", "OCOD5", "BCDA5", "CODV5",
    "VERSN", "CODVN", "TZONE", "ZBVMASTER", "PASSCODE", "PWDCHGDATE", "PWDSTATE", "RESERVED",
    "PWDHISTORY", "PWDLGNDATE", "PWDSETDATE", "PWDINITIAL", "PWDLOCKDATE", "PWDSALTEDHASH",
    "SECURITY_POLICY", "APPROVER_NAME",
)  # fmt: skip

# USH02 (password change history) adds change metadata (date/time/author, and the transaction
# TCODE / report REPID that made the change) and no SECURITY_POLICY. Recognized so they do not
# show up as unknown columns and the tab-header detector accepts the row; not stored in ``users``.
USH02_EXTRA: frozenset[str] = frozenset({"MODDA", "MODTI", "MODBE", "TCODE", "REPID"})

DATE_FIELDS = frozenset(
    {"GLTGV", "GLTGB", "ERDAT", "TRDAT", "PWDCHGDATE", "PWDLGNDATE", "PWDSETDATE", "PWDLOCKDATE"}
    | {f"BCDA{i}" for i in HISTORY_SLOTS}
)
INT_FIELDS = frozenset({"LOCNT", "UFLAG", "PWDSTATE", "PWDINITIAL", "PWDHISTORY", "RESERVED"})
HASH_FIELDS = frozenset(
    {"BCODE", "PASSCODE", "PWDSALTEDHASH"}
    | {f"OCOD{i}" for i in HISTORY_SLOTS}
    | {f"BCDA{i}" for i in HISTORY_SLOTS}
    | {f"CODV{i}" for i in HISTORY_SLOTS}
)
# Columns stored in the ``users`` table (hash material lives in ``hashes``).
USER_FIELDS: tuple[str, ...] = tuple(f for f in TECH_FIELDS if f not in HASH_FIELDS)


def _seq(prefix: str) -> list[str]:
    return [f"{prefix}{i}" for i in HISTORY_SLOTS]


# Label (normalized with ``norm_label``) -> technical names, consumed in order.
# EN labels below were checked against a real SE16N export. FR labels are best effort
# (no FR SE16N sample yet): unknown headers are reported, add them here.
_RAW_LABELS: dict[str, list[str]] = {
    # --- EN (SE16N / ALV) ---
    "client": ["MANDT"],
    "user name": ["BNAME"],
    "user": ["BNAME"],
    "initial password": ["BCODE", *_seq("OCOD")],
    "valid from": ["GLTGV"],
    "valid to": ["GLTGB"],
    "valid through": ["GLTGB"],
    "user type": ["USTYP"],
    "group": ["CLASS"],
    "user group": ["CLASS"],
    "failed": ["LOCNT"],
    "failed logons": ["LOCNT"],
    "lock": ["UFLAG"],
    "lock status": ["UFLAG"],
    "account no": ["ACCNT"],
    "account no.": ["ACCNT"],
    "creator": ["ANAME"],
    "created by": ["ANAME"],
    "created on": ["ERDAT"],
    "logon": ["TRDAT", "LTIME"],
    "last logon": ["TRDAT"],
    "password": [*_seq("BCDA"), "PWDCHGDATE"],
    "code vers.": [*_seq("CODV"), "CODVN"],
    "code version": [*_seq("CODV"), "CODVN"],
    "user master record version": ["VERSN"],
    "time zone": ["TZONE"],
    "cua": ["ZBVMASTER"],
    "password hash value (sha1, 160 bit)": ["PASSCODE"],
    "password change": ["PWDSTATE"],
    "cua control": ["RESERVED"],
    "ext. hist.": ["PWDHISTORY"],
    "pw logon": ["PWDLGNDATE"],
    "pw reset": ["PWDSETDATE"],
    "initial pw": ["PWDINITIAL"],
    "pw lock": ["PWDLOCKDATE"],
    "password hash value": ["PWDSALTEDHASH"],
    "policy": ["SECURITY_POLICY"],
    "security policy": ["SECURITY_POLICY"],
    "appr name": ["APPROVER_NAME"],
    # --- FR (best effort, to be confirmed with a FR SE16N export) ---
    "mandant": ["MANDT"],
    "nom utilisateur": ["BNAME"],
    "nom d'utilisateur": ["BNAME"],
    "utilisateur": ["BNAME"],
    "mot de passe initial": ["BCODE", *_seq("OCOD")],
    "valable du": ["GLTGV"],
    "valable de": ["GLTGV"],
    "valable au": ["GLTGB"],
    "valable jusqu'au": ["GLTGB"],
    "valable jusqu'a": ["GLTGB"],
    "type utilisateur": ["USTYP"],
    "type d'utilisateur": ["USTYP"],
    "groupe": ["CLASS"],
    "groupe utilisateurs": ["CLASS"],
    "echecs": ["LOCNT"],
    "connexions erronees": ["LOCNT"],
    "blocage": ["UFLAG"],
    "statut blocage": ["UFLAG"],
    "numero de compte": ["ACCNT"],
    "createur": ["ANAME"],
    "cree par": ["ANAME"],
    "cree le": ["ERDAT"],
    "connexion": ["TRDAT", "LTIME"],
    "mot de passe": [*_seq("BCDA"), "PWDCHGDATE"],
    "version code": [*_seq("CODV"), "CODVN"],
    "vers. code": [*_seq("CODV"), "CODVN"],
    "fuseau horaire": ["TZONE"],
    "valeur de hachage du mot de passe": ["PWDSALTEDHASH"],
    "valeur hash du mot de passe": ["PWDSALTEDHASH"],
    "regle de securite": ["SECURITY_POLICY"],
}


def norm_label(label: str) -> str:
    """Lowercase, strip accents, collapse whitespace."""
    decomposed = unicodedata.normalize("NFKD", label)
    no_accents = "".join(c for c in decomposed if not unicodedata.combining(c))
    return " ".join(no_accents.lower().split())


LABELS: dict[str, list[str]] = {norm_label(k): v for k, v in _RAW_LABELS.items()}
_TECH_SET = frozenset(TECH_FIELDS)


@dataclass(slots=True)
class HeaderResolution:
    columns: list[str | None]
    unknown: list[str] = field(default_factory=list)
    by_label: bool = False

    @property
    def known(self) -> set[str]:
        return {c for c in self.columns if c}


def resolve_header(cells: list[str]) -> HeaderResolution:
    """Map header cells to technical names (``None`` for empty/unknown cells)."""
    used: set[str] = set()
    label_pos: dict[str, int] = {}
    out: list[str | None] = []
    unknown: list[str] = []
    by_label = False
    for raw in cells:
        cell = raw.strip()
        if not cell:
            out.append(None)
            continue
        up = cell.upper()
        name: str | None = None
        if (up in _TECH_SET and up not in used) or (up in USH02_EXTRA and up not in used):
            name = up
        elif len(up) >= 4 and up.isidentifier():
            candidates = [t for t in TECH_FIELDS if t.startswith(up) and t not in used]
            if len(candidates) == 1:
                name = candidates[0]
        if name is None:
            key = norm_label(cell)
            seq = LABELS.get(key)
            if seq:
                i = label_pos.get(key, 0)
                while i < len(seq) and seq[i] in used:
                    i += 1
                if i < len(seq):
                    name = seq[i]
                    label_pos[key] = i + 1
                    by_label = True
        if name is None:
            unknown.append(cell)
        else:
            used.add(name)
        out.append(name)
    return HeaderResolution(columns=out, unknown=unknown, by_label=by_label)


def looks_like_header(cells: list[str], minimum: int = 3) -> bool:
    """True when the cells resolve to at least ``minimum`` known columns, BNAME included."""
    res = resolve_header(cells)
    known = res.known
    return "BNAME" in known and len(known) >= minimum


def all_cells_known(cells: list[str]) -> bool:
    """True when every non-empty cell is a known column (used for SE17 header blocks)."""
    non_empty = [c for c in cells if c.strip()]
    if not non_empty:
        return False
    res = resolve_header(cells)
    return not res.unknown
