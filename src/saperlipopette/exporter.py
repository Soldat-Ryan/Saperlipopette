"""Export uncracked hashes to hashcat/john files, one file per (kind, variant, role)."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from saperlipopette.cracking import Mode, Tool, hash_line, mode_for
from saperlipopette.db import output_dir
from saperlipopette.hashes import Kind, Role
from saperlipopette.queries import crack_family, current_imports, load_cracks

ROLE_ORDER = {Role.REFERENCE: 0, Role.SUPPORT: 1, Role.STALE: 2, Role.HISTORY: 3}
EXPORT_ROLES = (Role.REFERENCE, Role.SUPPORT, Role.STALE, Role.HISTORY)


@dataclass(slots=True)
class HashFile:
    path: Path
    tool: Tool
    kind: Kind
    variant: str
    role: Role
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
        """Suggested commands, de-duplicated, ordered by role then kind."""
        out: list[str] = []
        for hf in sorted(self.files, key=lambda f: (ROLE_ORDER[f.role], f.kind.value, f.variant)):
            rel = hf.path.name
            if hf.tool == Tool.HASHCAT and hf.mode.hashcat:
                out.append(f"hashcat -a 0 -m {hf.mode.hashcat} {rel} <wordlist>    # {_label(hf)}")
            elif hf.tool == Tool.JOHN and hf.mode.john:
                out.append(f"john --format={hf.mode.john} --wordlist=<wordlist> {rel}    # {_label(hf)}")
        return out


def _label(hf: HashFile) -> str:
    return f"{hf.kind.value}/{hf.variant} {hf.role.value} ({hf.count})"


def export_hashes(
    conn: sqlite3.Connection,
    db_path: Path,
    tools: tuple[Tool, ...] = (Tool.HASHCAT, Tool.JOHN),
    sid: str | None = None,
    mandt: str | None = None,
    roles: tuple[Role, ...] = EXPORT_ROLES,
) -> ExportResult:
    """Write one file per (SID-MANDT, tool, kind, variant, role) for every non-empty, not-yet-cracked
    hash of the current snapshots. Returns a summary."""
    result = ExportResult(base_dir=output_dir(db_path))
    cracks = load_cracks(conn)
    wanted_roles = set(roles)
    for imp in current_imports(conn, sid, mandt):
        # (tool, kind, variant, role) -> list of lines, plus unsafe counts
        buckets: dict[tuple[Tool, Kind, str, Role], list[str]] = defaultdict(list)
        hashes = conn.execute(
            "SELECT bname, kind, variant, value, role FROM hashes "
            "WHERE import_id = ? AND value != '' AND role != 'empty' ORDER BY bname, kind, slot",
            (imp["id"],),
        ).fetchall()
        for row in hashes:
            kind = Kind(row["kind"])
            role = Role(row["role"])
            if role not in wanted_roles:
                continue
            if (crack_family(kind), row["value"]) in cracks:
                result.skipped_cracked += 1
                continue
            result.total_hashes += 1
            for tool in tools:
                line = hash_line(tool, kind, row["bname"], row["value"])
                if line is None:  # unsafe salt (BNAME not usable), reported once per (kind, variant)
                    if tool == tools[0]:
                        key = (kind.value, row["variant"])
                        result.unsafe[key] = result.unsafe.get(key, 0) + 1
                    continue
                buckets[(tool, kind, row["variant"], role)].append(line)
        if not buckets:
            continue
        folder = output_dir(db_path) / f"{imp['sid']}-{imp['mandt']}" / "hashes"
        folder.mkdir(parents=True, exist_ok=True)
        for (tool, kind, variant, role), lines in buckets.items():
            deduped = sorted(set(lines))
            name = f"{imp['sid']}-{imp['mandt']}.{kind.value}.{variant}.{role.value}.{tool.value}"
            path = folder / name
            path.write_text("\n".join(deduped) + "\n", encoding="utf-8")
            result.files.append(
                HashFile(path, tool, kind, variant, role, mode_for(kind, variant), len(deduped))
            )
    return result
