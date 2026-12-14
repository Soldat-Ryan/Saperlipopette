"""Structure-only anonymizer.

Produce a shareable copy of a problematic SAP export that keeps the EXACT structure a parser
sees -- header/column labels, delimiters, column widths, separators, control characters, leading
spaces and other anomalies -- while replacing every real value (user names, hashes, SIDs, client
numbers, full names, checker ids, dates...) with neutral, same-length placeholders.

Goal: let people share a file that reproduces a parsing/format bug WITHOUT leaking any real data.
Rules, per line:
  * a separator line (only spaces, dashes, pipes) is kept verbatim;
  * the first delimited line (pipe/tab) is the table header -> kept verbatim (column labels only);
  * any other delimited line is a data row -> every word character is masked;
  * a non-delimited line is metadata -> known label words are kept, everything else is masked.
Masking is length-preserving: letters -> 'x', digits -> '0', other word chars -> 'x'. Everything
that is not a word character (spaces, '|', tabs, '-', ':', '.', control chars, BOM) is left as is.
"""

from __future__ import annotations

import re
import unicodedata

_WORD = re.compile(r"\w+", re.UNICODE)
_SEP = re.compile(r"^[\s|+.\-]*$")  # dashes / pipes / spaces only -> structural separator


def _norm(token: str) -> str:
    """Lowercase + strip accents, for label matching ('Syst\u00e8me' -> 'systeme')."""
    return unicodedata.normalize("NFKD", token).encode("ascii", "ignore").decode().lower()


# Label words the parsers key on. Metadata lines keep these; all other words are masked.
# (Table headers are kept verbatim, so column field codes need not be listed here.)
_LABEL_WORDS: tuple[str, ...] = (
    # SUIM metadata (FR + EN)
    "Syst\u00e8me",
    "System",
    "Mandant",
    "Client",
    "Nbre",
    "utilisateurs",
    "utilisateur",
    "s\u00e9lectionn\u00e9s",
    "s\u00e9lectionn\u00e9es",
    "Number",
    "of",
    "Users",
    "Selected",
    "entr\u00e9es",
    "V\u00e9rifi\u00e9",
    "Contr\u00f4l\u00e9",
    "par",
    "Checked",
    "by",
    "Crit\u00e8res",
    "Code",
    "de",
    "transaction",
    "Edition",
    "liste",
    "dynamique",
    "Dynamic",
    "List",
    "Display",
    "selection",
    "criteria",
    "pour",
    "sel",
    "complexe",
    "roles",
    "profils",
    # USR02 SE16 list block
    "Table",
    "USR02",
    "Displayed",
    "Fields",
    "Fixed",
    "Columns",
    "Width",
)
_LABELS: frozenset[str] = frozenset(_norm(w) for w in _LABEL_WORDS)


def _mask_token(tok: str) -> str:
    return "".join("0" if c.isdigit() else "x" for c in tok)


def _mask_all_words(line: str) -> str:
    return _WORD.sub(lambda m: _mask_token(m.group()), line)


def _scrub_metadata(line: str) -> str:
    def repl(m: re.Match[str]) -> str:
        tok = m.group()
        return tok if _norm(tok) in _LABELS else _mask_token(tok)

    return _WORD.sub(repl, line)


def _is_delimited(line: str) -> bool:
    return "|" in line or "\t" in line


def structure_only(text: str) -> str:
    """Return a structure-preserving, value-masked copy of ``text`` (see module docstring)."""
    out: list[str] = []
    header_seen = False
    for raw in text.splitlines(keepends=True):
        body = raw.rstrip("\r\n")
        eol = raw[len(body) :]
        if _SEP.match(body):  # separator / blank -> keep
            out.append(raw)
        elif _is_delimited(body):
            if not header_seen:  # first table line = header (column labels) -> keep verbatim
                header_seen = True
                out.append(raw)
            else:  # data row -> mask every value
                out.append(_mask_all_words(body) + eol)
        else:  # metadata -> keep label words, mask the rest
            out.append(_scrub_metadata(body) + eol)
    return "".join(out)
