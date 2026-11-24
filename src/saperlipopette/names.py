"""Account-name analysis: suspicious characters and look-alike accounts.

SU01 only creates upper-case names without leading spaces. Anything else means the account was
created another way (direct DB insert, broken interface, deliberate hiding). The most valuable case
in a pentest is the **look-alike**: two distinct accounts that read the same, e.g. ``" ADMIN"`` and
``"ADMIN"``, or ``"ADMIN"`` with a Cyrillic ``А``, each with its own password.
"""

from __future__ import annotations

import unicodedata
from collections import defaultdict
from collections.abc import Iterable

LEADING_SPACE = "leading space"
INNER_SPACE = "inner space"
UNICODE_SPACE = "unicode space"
CONTROL = "control chars"
INVISIBLE = "invisible chars"
LOWERCASE = "lowercase"
NON_ASCII = "non-ASCII"
HOMOGLYPH = "homoglyph"

# Letters that render like Latin capitals (Cyrillic, Greek). Not exhaustive: the usual suspects.
CONFUSABLES = str.maketrans(
    "АВЕЅІЈКМНОРСТХУаеіјорсхуᴀΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "ABESIJKMHOPCTXYAEIJOPCXYAABEZHIKMNOPTYX",
)  # fmt: skip


def name_flags(name: str) -> list[str]:
    """What makes this name unusual for a SAP user name (empty list = ordinary)."""
    flags: list[str] = []
    if name[:1] == " ":
        flags.append(LEADING_SPACE)
    if " " in name.strip(" "):
        flags.append(INNER_SPACE)
    cats = {unicodedata.category(c) for c in name}
    if any(unicodedata.category(c).startswith("Z") and c != " " for c in name):
        flags.append(UNICODE_SPACE)
    if "Cc" in cats:
        flags.append(CONTROL)
    if "Cf" in cats:
        flags.append(INVISIBLE)
    if any(c.islower() for c in name):
        flags.append(LOWERCASE)
    if any(ord(c) > 127 for c in name):
        flags.append(NON_ASCII)
        if name.translate(CONFUSABLES) != name:
            flags.append(HOMOGLYPH)
    return flags


def skeleton(name: str) -> str:
    """How the name *reads*: invisible chars dropped, spaces trimmed, case and homoglyphs folded."""
    s = unicodedata.normalize("NFKC", name)
    s = "".join(" " if unicodedata.category(c).startswith("Z") else c for c in s)
    s = "".join(c for c in s if unicodedata.category(c) not in ("Cc", "Cf"))
    return s.strip(" ").translate(CONFUSABLES).upper()


def lookalike_groups(names: Iterable[str]) -> list[list[str]]:
    """Groups of distinct names that read the same (each group has at least two names)."""
    by_skel: dict[str, set[str]] = defaultdict(set)
    for n in names:
        sk = skeleton(n)
        if sk:
            by_skel[sk].add(n)
    groups = [sorted(g, key=lambda n: (n != skeleton(n), n)) for g in by_skel.values() if len(g) > 1]
    return sorted(groups, key=lambda g: skeleton(g[0]))


def lookalike_index(names: Iterable[str]) -> dict[str, list[str]]:
    """name -> the other names it can be confused with."""
    out: dict[str, list[str]] = {}
    for group in lookalike_groups(names):
        for n in group:
            out[n] = [o for o in group if o != n]
    return out
