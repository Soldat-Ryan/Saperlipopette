"""Export uncracked hashes to hashcat/john files, consolidated per SID across clients and roles.

BCODE/PASSCODE are salted with the BNAME, so they get one file per tool; PWDSALTEDHASH embeds its
own salt and uses the same string for both tools, so it gets one file per variant. Clients
(mandants) and roles are merged - cracks are matched back by hash value, so nothing is lost.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette.cracking import Mode, Tool, hash_line, mode_for, needs_salt
from saperlipopette.db import output_dir
from saperlipopette.hashes import Kind, Role
from saperlipopette.queries import crack_family, current_imports, load_cracks

EXPORT_ROLES = (Role.REFERENCE, Role.SUPPORT, Role.STALE, Role.HISTORY)


@dataclass(slots=True)
class HashFile:
    path: Path
    tool: Tool | None  # None = the file works for both hashcat and john (PWDSALTEDHASH)
    kind: Kind
    variant: str
    mode: Mode
    count: int


@dataclass(slots=True)
class ExportResult:
    files: list[HashFile] = field(default_factory=list)
    unsafe: dict[tuple[str, str], int] = field(default_factory=dict)  # (kind, variant) -> count
    total_hashes: int = 0
    skipped_cracked: int = 0
    base_dir: Path | None = None

    def commands(self) -> list[str]:
        """Suggested commands, de-duplicated, ordered by kind then variant."""
        out: list[str] = []
        for hf in sorted(self.files, key=lambda f: (f.kind.value, f.variant, f.tool.value if f.tool else "")):
            rel = hf.path  # exact path, copy-pastable from any cwd
            if hf.tool in (None, Tool.HASHCAT) and hf.mode.hashcat:
                out.append(f"hashcat -a 0 -m {hf.mode.hashcat} {rel} <wordlist>    # {_label(hf)}")
            if hf.tool in (None, Tool.JOHN) and hf.mode.john:
                out.append(f"john --format={hf.mode.john} --wordlist=<wordlist> {rel}    # {_label(hf)}")
        return out


def _label(hf: HashFile) -> str:
    variant = f"/{hf.variant}" if hf.variant else ""
    return f"{hf.kind.value}{variant} ({hf.count})"


def export_hashes(
    conn: sqlite3.Connection,
    db_path: Path,
    tools: tuple[Tool, ...] = (Tool.HASHCAT, Tool.JOHN),
    sid: str | None = None,
    mandt: str | None = None,
    roles: tuple[Role, ...] = EXPORT_ROLES,
) -> ExportResult:
    """Consolidated export of the uncracked current hashes: one file per SID, clients and roles
    merged. BCODE/PASSCODE -> one file per tool (BNAME salt); PWDSALTEDHASH -> one file per variant,
    shared by both tools. ``roles`` restricts what is included (e.g. references first)."""
    result = ExportResult(base_dir=output_dir(db_path))
    cracks = load_cracks(conn)
    wanted_roles = set(roles)
    # (sid, kind, variant, tool|None) -> de-duplicated lines, merged across clients and roles
    buckets: dict[tuple[str, Kind, str, Tool | None], set[str]] = defaultdict(set)
    for imp in current_imports(conn, sid, mandt):
        s = imp["sid"]
        rows = conn.execute(
            "SELECT bname, kind, variant, value, role FROM hashes "
            "WHERE import_id = ? AND value != '' AND role != 'empty' ORDER BY bname, kind, slot",
            (imp["id"],),
        ).fetchall()
        for row in rows:
            kind = Kind(row["kind"])
            if Role(row["role"]) not in wanted_roles:
                continue
            if (crack_family(kind), row["value"]) in cracks:
                result.skipped_cracked += 1
                continue
            result.total_hashes += 1
            if needs_salt(kind):  # BCODE/OCOD/PASSCODE: one file per tool, variants merged
                for tool in tools:
                    line = hash_line(tool, kind, row["bname"], row["value"])
                    if line is None:  # unsafe salt (BNAME not usable), reported once per (kind, variant)
                        if tool == tools[0]:
                            key = (kind.value, row["variant"])
                            result.unsafe[key] = result.unsafe.get(key, 0) + 1
                        continue
                    buckets[(s, kind, "", tool)].add(line)
            else:  # PWDSALTEDHASH: one file per variant, usable by both tools
                buckets[(s, kind, row["variant"], None)].add(
                    hash_line(tools[0], kind, row["bname"], row["value"])
                )
    for (s, kind, variant, tool), lines in buckets.items():
        folder = output_dir(db_path) / s / "hashes"
        folder.mkdir(parents=True, exist_ok=True)
        if tool is None:
            name = f"{s}.{kind.value}.{variant}"
            mode = mode_for(kind, variant)
        else:
            name = f"{s}.{kind.value}.{tool.value}"
            mode = mode_for(kind, "B" if kind in (Kind.BCODE, Kind.OCOD) else "")
        path = folder / name
        path.write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8")
        result.files.append(HashFile(path, tool, kind, variant, mode, len(lines)))
    return result
