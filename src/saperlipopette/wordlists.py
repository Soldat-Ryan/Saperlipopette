"""Wordlist generation: cracked, escalate, context, defaults, and a user:password export.

All outputs are deduplicated. A password containing control characters is written as ``$HEX[..]``
(hashcat and john both read it back). Colors never appear here; this is file output only.
"""

from __future__ import annotations

import itertools
import sqlite3
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from saperlipopette.cracking import wordlist_token
from saperlipopette.db import output_dir
from saperlipopette.hashes import Kind, Role, Status
from saperlipopette.queries import crack_family, load_users, mask_password

MAX_CASE_ALPHA = 8  # 2^8 case permutations cap per password
CONTEXT_FILE = "context.toml"


@dataclass(slots=True)
class WordlistResult:
    path: Path
    count: int
    extra: dict[str, Path] = field(default_factory=dict)  # e.g. a companion rules file


def _wl_dir(db_path: Path, sid: str | None) -> Path:
    base = output_dir(db_path) / "wordlists"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _write(path: Path, tokens: list[str]) -> int:
    uniq = list(dict.fromkeys(tokens))
    path.write_text("\n".join(uniq) + ("\n" if uniq else ""), encoding="utf-8")
    return len(uniq)


def _suffix(sid: str | None) -> str:
    return f".{sid}" if sid else ""


# --------------------------------------------------------------------------- cracked


def _cracks_with_roles(conn: sqlite3.Connection, sid: str | None) -> list[tuple[str, str, set[Role]]]:
    """(password, encoding, roles) for every stored crack that matches a current hash."""
    role_by_value: dict[tuple[str, str], set[Role]] = {}
    for u in load_users(conn, sid):
        for h in u.hashes:
            if h.value:
                role_by_value.setdefault((crack_family(h.kind), h.value), set()).add(h.role)
    out = []
    for row in conn.execute("SELECT hash_kind, hash_value, password, pw_encoding FROM cracks"):
        roles = role_by_value.get((row["hash_kind"], row["hash_value"]))
        if roles:
            out.append((row["password"], row["pw_encoding"], roles))
    return out


def wordlist_cracked(
    conn: sqlite3.Connection, db_path: Path, sid: str | None = None, roles: tuple[Role, ...] | None = None
) -> WordlistResult:
    """All cracked passwords, including those from ``stale``/``history`` hashes (old passwords)."""
    wanted = set(roles) if roles else None
    tokens = [
        wordlist_token(pw, enc)
        for pw, enc, hroles in _cracks_with_roles(conn, sid)
        if wanted is None or (hroles & wanted)
    ]
    path = _wl_dir(db_path, sid) / f"cracked{_suffix(sid)}.wordlist"
    return WordlistResult(path, _write(path, tokens))


# --------------------------------------------------------------------------- escalate


def case_variants(word: str, cap: int = MAX_CASE_ALPHA) -> list[str]:
    """All upper/lower combinations of the alphabetic characters (capped at ``2**cap``)."""
    positions = [i for i, c in enumerate(word) if c.isalpha()][:cap]
    base = list(word.lower())
    out = set()
    for combo in itertools.product((0, 1), repeat=len(positions)):
        chars = base[:]
        for pos, upper in zip(positions, combo, strict=True):
            chars[pos] = chars[pos].upper() if upper else chars[pos]
        out.add("".join(chars))
    return sorted(out)


# hashcat rules to extend an 8-char BCODE candidate (append 1-2 common trailing chars).
EXTEND_RULES = [":"] + [f"${c}" for c in "0123456789!."] + [f"${a}${b}" for a in "12" for b in "!."]


def wordlist_escalate(conn: sqlite3.Connection, db_path: Path, sid: str | None = None) -> WordlistResult:
    """From BCODE (``partial``) cracks: all case variants, plus a rules file to go past 8 chars.
    From PASSCODE cracks: direct candidates for the matching PWDSALTEDHASH."""
    users = load_users(conn, sid)
    candidates: list[str] = []
    has_8 = False
    for u in users:
        st = u.status
        if st.status == Status.PARTIAL and st.known_prefix:
            candidates.extend(case_variants(st.known_prefix))
            has_8 = has_8 or len(st.known_prefix) == 8
        elif st.status == Status.CRACKED and st.via == Kind.PASSCODE and st.password:
            candidates.append(wordlist_token(st.password, "utf-8"))
    path = _wl_dir(db_path, sid) / f"escalate{_suffix(sid)}.wordlist"
    result = WordlistResult(path, _write(path, candidates))
    if has_8:
        rules = path.with_suffix(".rules")
        rules.write_text("\n".join(EXTEND_RULES) + "\n", encoding="utf-8")
        result.extra["rules"] = rules
    return result


# --------------------------------------------------------------------------- context


def _load_context(db_path: Path) -> dict:
    try:
        import tomllib  # stdlib >= 3.11
    except ModuleNotFoundError:  # pragma: no cover - only on older local smoke runs
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError:
            return {}
    alt = output_dir(db_path) / CONTEXT_FILE
    for p in (alt, Path(CONTEXT_FILE)):
        if p.is_file():
            with p.open("rb") as fh:
                return tomllib.load(fh)
    return {}


def _mutations(words: list[str], years: list[str]) -> list[str]:
    seasons = ["", "Winter", "Spring", "Summer", "Autumn", "Fall", "Hiver", "Printemps", "Ete", "Automne"]
    suffixes = ["", "!", "1", "01", "123", "!", "#", "2", "@"]
    out: list[str] = []
    for base in words:
        for b in {base, base.capitalize(), base.upper(), base.lower()}:
            out.append(b)
            for y in years:
                out.append(f"{b}{y}")
                out.append(f"{b}{y}!")
            for suf in suffixes:
                out.append(f"{b}{suf}")
    for season in seasons:
        for y in years:
            out.append(f"{season}{y}")
            out.append(f"{season}{y}!")
    return [w for w in out if w]


def wordlist_context(conn: sqlite3.Connection, db_path: Path, sid: str | None = None) -> WordlistResult:
    """Classic context-based candidates from ``context.toml`` plus BNAME/SID/client and years.

    ``context.toml`` example::

        client = "ACME"
        city = "Lyon"
        keywords = ["acme", "lyon", "widgets"]
        years = [2023, 2024, 2025]
    """
    ctx = _load_context(db_path)
    words: set[str] = set()
    for key in ("client", "city"):
        if ctx.get(key):
            words.add(str(ctx[key]))
    words.update(str(w) for w in ctx.get("keywords", []))
    imports = {(u.sid, u.mandt) for u in load_users(conn, sid)}
    for s, m in imports:
        words.add(s)
        words.add(f"{s}{m}")
    this_year = date.today().year
    years = [str(y) for y in ctx.get("years", range(this_year - 3, this_year + 1))]
    years += [y[2:] for y in years]
    tokens = _mutations(sorted(words), years)
    path = _wl_dir(db_path, sid) / f"context{_suffix(sid)}.wordlist"
    return WordlistResult(path, _write(path, tokens))


# --------------------------------------------------------------------------- defaults


def wordlist_defaults(conn: sqlite3.Connection, db_path: Path, sid: str | None = None) -> WordlistResult:
    from saperlipopette.defaults import default_passwords

    path = _wl_dir(db_path, sid) / "defaults.wordlist"
    return WordlistResult(path, _write(path, default_passwords()))


# --------------------------------------------------------------------------- user:password


def export_user_passwords(
    conn: sqlite3.Connection, db_path: Path, sid: str | None = None, hide_pwd: bool = False
) -> WordlistResult:
    """Global ``BNAME:password`` for every account with a known password (reference crack)."""
    lines: list[str] = []
    for u in load_users(conn, sid):
        if u.status.status == Status.CRACKED and u.status.password is not None:
            pw = mask_password(u.status.password, hide_pwd)
            lines.append(f"{u.sid}\t{u.mandt}\t{u.bname}\t{pw}")
    path = _wl_dir(db_path, sid) / f"user-passwords{_suffix(sid)}.tsv"
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return WordlistResult(path, len(lines))
