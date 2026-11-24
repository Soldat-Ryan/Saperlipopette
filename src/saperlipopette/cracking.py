"""Cracking workflow helpers: tool formats, hash export lines, potfile parsing, passwords.

The BNAME is the **salt** for BCODE and PASSCODE, so it must appear verbatim in the hashcat/john
line. A name that is not plain ASCII, or that contains ``$`` or ``:``, cannot be expressed safely
(the separator breaks, or the SAP code-page salt differs from the file's UTF-8 bytes): such hashes
go to a ``.unsafe`` file for the tester to handle. PWDSALTEDHASH embeds its own salt, so the name
is irrelevant and the hash is always exportable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from saperlipopette.hashes import Kind, salted_variant

HEX_RE = re.compile(r"^\$HEX\[([0-9A-Fa-f]*)\]$")
_SAFE_SALT = re.compile(r"^[\x21-\x7e]+$")  # printable ASCII, no space
_UNSAFE_SALT_CHARS = frozenset("$:")


class Tool(str, Enum):
    HASHCAT = "hashcat"
    JOHN = "john"


@dataclass(frozen=True, slots=True)
class Mode:
    hashcat: str | None  # hashcat -m value, None when unsupported
    john: str | None  # john --format value
    note: str = ""


# (kind, variant) -> cracking modes. Variant for bcode is the CODVN (B, or legacy A/C/D/E);
# for pwdsaltedhash it is the salted-hash variant (x-issha-1024, x-issha512-15000...).
def mode_for(kind: Kind, variant: str) -> Mode:
    if kind in (Kind.BCODE, Kind.OCOD):
        if variant == "B":
            return Mode("7700", "sapb", "7701 for a partial hash from RFC_READ_TABLE")
        return Mode("7700", "sapb", f"CODVN {variant}: legacy BCODE variant, verify tool support")
    if kind == Kind.PASSCODE:
        return Mode("7800", "sapg", "7801 for a partial hash from RFC_READ_TABLE")
    if kind == Kind.PWDSALTEDHASH:
        if variant == "x-issha-1024":
            return Mode("10300", "saph")
        if variant == "x-issha512-15000":
            return Mode("35000", "saph", "{x-isSHA512, 15000}: hashcat -m 35000 (recent build required)")
        return Mode(None, "saph", f"{variant}: unknown salted-hash variant, verify tool support")
    return Mode(None, None, f"{kind.value}: no known cracking mode")


def salt_is_safe(bname: str) -> bool:
    """Can this BNAME be used verbatim as a hashcat/john salt?"""
    return bool(_SAFE_SALT.match(bname)) and not (_UNSAFE_SALT_CHARS & set(bname))


def needs_salt(kind: Kind) -> bool:
    """BCODE and PASSCODE are salted with the BNAME; PWDSALTEDHASH embeds its own salt."""
    return kind in (Kind.BCODE, Kind.OCOD, Kind.PASSCODE)


def hash_line(tool: Tool, kind: Kind, bname: str, value: str) -> str | None:
    """One export line, or ``None`` when the name cannot be used as a safe salt."""
    if not needs_salt(kind):
        return value  # PWDSALTEDHASH: salt embedded, map back by hash value
    if not salt_is_safe(bname):
        return None
    if tool == Tool.HASHCAT:
        return f"{bname}${value}"
    return f"{bname:<40}${value}"  # john: username padded to 40 (works old and new)


def parse_hash_line_value(line: str, tool: Tool) -> tuple[str, str] | None:
    """Reverse of ``hash_line`` for mapping a potfile entry back: ``(kind_hint, hash_value)``.

    ``kind_hint`` is ``"salted"`` (value is a full ``{x-is...}`` hash) or ``"salted_short"``
    (``BNAME$HEXHASH``: a BCODE or PASSCODE whose length tells them apart).
    """
    if line.startswith("{x-is"):
        return "salted", line
    if "$" in line:
        return "salted_short", line.rsplit("$", 1)[1]
    return None


# --------------------------------------------------------------------------- passwords


def decode_hex_token(value: str) -> tuple[str, str]:
    """Expand a ``$HEX[..]`` password token. Returns ``(password, encoding)`` where encoding is
    'utf-8' when the bytes are valid UTF-8, else 'latin-1' (byte-preserving, may look like mojibake
    but round-trips exactly for re-use in wordlists)."""
    m = HEX_RE.match(value)
    if not m:
        return value, "utf-8"
    raw = bytes.fromhex(m.group(1))
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1"


def password_bytes(password: str, encoding: str) -> bytes:
    return password.encode(encoding if encoding in ("utf-8", "latin-1") else "utf-8", errors="surrogatepass")


_NEEDS_HEX = re.compile(r"[\x00-\x1f\x7f]")  # control chars break a line-based wordlist


def wordlist_token(password: str, encoding: str) -> str:
    """A password as one wordlist line: ``$HEX[..]`` when it contains control characters (which
    hashcat and john both accept), otherwise the password itself."""
    if _NEEDS_HEX.search(password):
        return f"$HEX[{password_bytes(password, encoding).hex()}]"
    return password


# --------------------------------------------------------------------------- potfile parsing


@dataclass(slots=True)
class Potline:
    hash_value: str
    password: str
    encoding: str


_SAP_SHAPE = re.compile(r"(\{x-is[^}]*\}[^:]*|\$(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})):")


def detect_potfile_tool(lines: list[str]) -> str:
    """'john', 'hashcat/john' or 'unknown'.

    For SAP, hashcat and john write the **same** potfile content: ``BNAME$HASH:pw`` for BCODE and
    PASSCODE, and a bare ``{x-issha, ...}:pw`` for PWDSALTEDHASH (confirmed on real exports). Only an
    explicit ``$sapb$``/``$sapg$``/``$saph$`` wrapper, written by some john builds, names the tool.
    Both are parsed identically, so the label is informational only."""
    saw_sap = False
    for line in lines[:500]:
        if "$sapb$" in line or "$sapg$" in line or "$saph$" in line:
            return "john"
        if not saw_sap and _SAP_SHAPE.search(line):
            saw_sap = True
    return "hashcat/john" if saw_sap else "unknown"


def parse_potline(line: str) -> Potline | None:
    """Parse ``hash:password`` from a hashcat or john potfile line. Returns ``None`` for a line that
    carries no recognizable SAP hash (counted and ignored, never a crash)."""
    s = line.rstrip("\n").rstrip("\r")
    if not s or ":" not in s:
        return None
    left, password = s.split(":", 1)
    password, encoding = decode_hex_token(password)
    # john wraps the hash as $sapb$USER$HASH / $sapg$USER$HASH / $saph$...; hashcat stores it bare.
    jm = re.match(r"^\$(sap[bg])\$(.*)\$([0-9A-Fa-f]+)$", left)
    if jm:
        return Potline(jm.group(3).upper(), password, encoding)
    jh = re.match(r"^\$saph\$(.+)$", left)
    if jh:
        return Potline(jh.group(1), password, encoding)
    if left.startswith("{x-is"):
        return Potline(left, password, encoding)
    if "$" in left:  # hashcat BCODE/PASSCODE: BNAME$HASH
        tail = left.rsplit("$", 1)[1]
        if re.fullmatch(r"[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40}", tail):
            return Potline(tail.upper(), password, encoding)
    if re.fullmatch(r"[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40}", left):  # bare hash (rare)
        return Potline(left.upper(), password, encoding)
    return None


def match_kind(hash_value: str) -> set[Kind]:
    """Possible hash kinds for a potfile hash value (used to match against stored hashes)."""
    if hash_value.startswith("{x-is"):
        return {Kind.PWDSALTEDHASH}
    n = len(hash_value)
    if n == 16:
        return {Kind.BCODE, Kind.OCOD}
    if n == 40:
        return {Kind.PASSCODE}
    return set()


def salted_mode_variant(hash_value: str) -> str:
    return salted_variant(hash_value)
