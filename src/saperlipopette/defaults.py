"""Public SAP default credentials for standard accounts (wordlist + findings in Lot 3).

Sources: SAP Notes / help.sap.com (standard users SAP*, DDIC, EARLYWATCH, TMSADM, SAPCPIC) and
long-public advisories. Clients 000/001/066 are the usual offenders.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DefaultCred:
    bname: str
    password: str
    clients: tuple[str, ...]  # clients where this default historically applies ("*" = any)


# (bname, password, clients). Several passwords per account are intentional (version/history).
DEFAULT_CREDS: tuple[DefaultCred, ...] = (
    DefaultCred("SAP*", "06071992", ("000", "001", "066")),
    DefaultCred("SAP*", "PASS", ("*",)),
    DefaultCred("DDIC", "19920706", ("000", "001")),
    DefaultCred("SAPCPIC", "ADMIN", ("000", "001")),
    DefaultCred("EARLYWATCH", "SUPPORT", ("066",)),
    DefaultCred("TMSADM", "PASSWORD", ("000",)),
    DefaultCred("TMSADM", "$1Pawd2&", ("000",)),
    DefaultCred("TMSADM", "ADMIN", ("*",)),
    # Solution Manager / diagnostics service users (SAP Note / advisories): init1234.
    DefaultCred("SMD_ADMIN", "init1234", ("*",)),
    DefaultCred("SMD_RFC", "init1234", ("*",)),
    DefaultCred("SOLMAN_ADMIN", "init1234", ("*",)),
    DefaultCred("SOLMAN_BTC", "init1234", ("*",)),
)

# Other well-known standard / technical accounts worth flagging when present and active.
STANDARD_ACCOUNTS = frozenset(
    {
        "SAP*", "DDIC", "SAPCPIC", "EARLYWATCH", "TMSADM", "ADSUSER", "ADS_AGENT", "J2EE_ADMIN",
        "ADMINISTRATOR", "SAPJSF", "SAPSUPPORT", "SUPPORT", "SAPOSS", "OSSSAP", "WF-BATCH", "WF_BATCH",
        "SMD_ADMIN", "SMD_RFC", "SOLMAN_ADMIN", "SOLMAN_BTC",
    }
)  # fmt: skip


def default_passwords() -> list[str]:
    """Unique default passwords, order-preserving."""
    seen: dict[str, None] = {}
    for cred in DEFAULT_CREDS:
        seen.setdefault(cred.password, None)
    return list(seen)


def defaults_for(bname: str, client: str | None = None) -> list[str]:
    """Default passwords that apply to ``bname`` (optionally narrowed to a client)."""
    out = []
    for cred in DEFAULT_CREDS:
        if cred.bname != bname:
            continue
        if client is None or "*" in cred.clients or client in cred.clients:
            out.append(cred.password)
    return out


def matched_default(bname: str, salted_hash: str = "", passcode: str = "", bcode: str = "") -> str | None:
    """Offline check: the default password this account's hashes match, or ``None``.

    A hash match is proof the password is in use, so the client filter is ignored (a default can be
    set in any client). Checks PWDSALTEDHASH (CODVN H/I), PASSCODE (CODVN F/G) and BCODE (CODVN B),
    so every code version is covered - see ``sapcrypt``.
    """
    salted = (salted_hash or "").strip()
    pc = (passcode or "").strip()
    bc = (bcode or "").strip()
    if not salted and not pc and not bc:
        return None
    from saperlipopette.sapcrypt import bcode_matches, issha_matches, passcode_matches  # local import

    for pw in defaults_for(bname.strip()):
        if (
            (salted and issha_matches(pw, salted))
            or (pc and passcode_matches(pw, bname, pc))
            or (bc and bcode_matches(pw, bname, bc))
        ):
            return pw
    return None
