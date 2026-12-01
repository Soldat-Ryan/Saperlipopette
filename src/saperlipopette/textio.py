"""Reading SAP GUI exports: encoding detection and safe line splitting.

SAP GUI writes UTF-8 (with or without BOM), UTF-16 or a Windows code page depending on the
export path and the GUI settings. Account names may contain garbage control characters
(observed: NUL, CR, TAB, VT, FF, FS), so lines are split on ``\\n`` only: ``str.splitlines()``
would also split on ``\\r``, ``\\x0b``, ``\\x0c``, ``\\x1c``..``\\x1e``, ``\\x85`` and break records.
"""

from __future__ import annotations

import codecs
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

# A valid multi-byte UTF-8 sequence (used to tell "UTF-8 with a few broken bytes" from cp1252).
_UTF8_MULTI = re.compile(rb"[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}")


@dataclass(slots=True)
class TextFile:
    path: Path
    encoding: str
    text: str
    sha256: str
    decode_errors: int = 0  # invalid byte sequences, kept as \xNN escapes

    @property
    def lines(self) -> list[str]:
        return split_lines(self.text)


def _decode_utf8_tolerant(raw: bytes) -> tuple[str, int]:
    """UTF-8 where invalid bytes (garbage account names) become ``\\xNN`` escapes: one corrupted
    name must not make the whole file fall back to cp1252."""
    errors = 0

    def handler(exc: UnicodeError) -> tuple[str, int]:
        nonlocal errors
        errors += 1
        bad = exc.object[exc.start : exc.end]  # type: ignore[attr-defined]
        return "".join(f"\\x{b:02x}" for b in bad), exc.end  # type: ignore[attr-defined]

    codecs.register_error("saperlipopette-escape", handler)
    return raw.decode("utf-8", errors="saperlipopette-escape"), errors


def decode_bytes(raw: bytes) -> tuple[str, str, int]:
    """Return ``(text, encoding, invalid_sequences)``.

    BOM first, then UTF-8 (tolerant when the file is clearly UTF-8 with a few broken bytes),
    then cp1252, then latin-1. Never raises.
    """
    if raw.startswith(codecs.BOM_UTF8):
        text, errors = _decode_utf8_tolerant(raw[len(codecs.BOM_UTF8) :])
        return text, "utf-8-sig", errors
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="replace"), "utf-16", 0
    # UTF-16 without BOM: NUL bytes on every other position.
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", errors="replace"), "utf-16-le", 0
    if len(raw) >= 4 and raw[0:1] == b"\x00" and raw[2:3] == b"\x00":
        return raw.decode("utf-16-be", errors="replace"), "utf-16-be", 0
    try:
        return raw.decode("utf-8"), "utf-8", 0
    except UnicodeDecodeError:
        pass
    text, errors = _decode_utf8_tolerant(raw)
    if len(_UTF8_MULTI.findall(raw)) > errors:  # mostly valid UTF-8: keep it, escape the rest
        return text, "utf-8", errors
    try:
        return raw.decode("cp1252"), "cp1252", 0
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1", 0


def split_lines(text: str) -> list[str]:
    """Split on LF only. Never use ``splitlines()`` here.

    The trailing CR is dropped only in CRLF files, so that a CR ending a garbage name in an LF file
    is kept.
    """
    lines = text.split("\n")
    body = lines[:-1] if lines and lines[-1] == "" else lines
    crlf = bool(body) and sum(line.endswith("\r") for line in body) * 2 > len(body)
    if not crlf:
        return lines
    return [line[:-1] if line.endswith("\r") else line for line in lines]


def read_text_file(path: str | Path) -> TextFile:
    p = Path(path)
    raw = p.read_bytes()
    text, encoding, errors = decode_bytes(raw)
    return TextFile(p, encoding, text, hashlib.sha256(raw).hexdigest(), errors)


def printable(value: str) -> str:
    """Escape non-printable characters for display (``\\x00``, ``\\r``...). Data is never altered."""
    out: list[str] = []
    for ch in value:
        if ch.isprintable():
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    text = "".join(out)
    # Leading/trailing spaces are invisible but meaningful (" ADMIN" is not "ADMIN"). Mark them with
    # U+2423 OPEN BOX so the name stays unquoted (clean in JSON/CSV/notes) while the space stays visible.
    if text[:1] == " " or text[-1:] == " ":
        lead = len(text) - len(text.lstrip(" "))
        trail = len(text) - len(text.rstrip(" "))
        text = "\u2423" * lead + text.strip(" ") + "\u2423" * trail
    return text


def has_control_chars(value: str) -> bool:
    return any(not ch.isprintable() for ch in value)
