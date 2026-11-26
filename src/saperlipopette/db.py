"""Workspace storage: one SQLite file per client.

Deleting a client's data at the end of an engagement = deleting ``workspaces/<name>.db`` and the
``workspaces/<name>/`` output folder.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from saperlipopette.columns import INT_FIELDS, USER_FIELDS

SCHEMA_VERSION = 1
ENV_WORKSPACE = "SAPERLIPOPETTE_WORKSPACE"
DEFAULT_DIR = Path("workspaces")
CURRENT_FILE = ".current"  # persistent active-workspace pointer under workspaces/
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class WorkspaceError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")  # noqa: UP017


def _user_columns_sql() -> str:
    cols = []
    for f in USER_FIELDS:
        sqltype = "INTEGER" if f in INT_FIELDS else "TEXT"
        cols.append(f"    {f.lower()} {sqltype}")
    return ",\n".join(cols)


SCHEMA = f"""
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS systems (
    id INTEGER PRIMARY KEY,
    sid TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (sid, label)
);

CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY,
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    mandt TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_path TEXT,
    file_sha256 TEXT NOT NULL,
    rows_sha256 TEXT NOT NULL,
    format TEXT NOT NULL,
    encoding TEXT,
    row_count INTEGER NOT NULL,
    announced_count INTEGER,
    imported_at TEXT NOT NULL,
    warnings TEXT
);
CREATE INDEX IF NOT EXISTS idx_imports_sys ON imports(system_id, mandt);

CREATE TABLE IF NOT EXISTS users (
    import_id INTEGER NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
{_user_columns_sql()},
    anomalies TEXT,              -- JSON list of field-level anomalies
    row_sha256 TEXT NOT NULL,
    PRIMARY KEY (import_id, bname)
);

CREATE TABLE IF NOT EXISTS hashes (
    id INTEGER PRIMARY KEY,
    import_id INTEGER NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
    bname TEXT NOT NULL,
    kind TEXT NOT NULL,          -- bcode | passcode | pwdsaltedhash | ocod | ush02
    slot INTEGER NOT NULL DEFAULT 0,
    variant TEXT NOT NULL,       -- B, A, F, x-issha-1024, x-issha512-15000...
    value TEXT NOT NULL,
    role TEXT NOT NULL,          -- reference | support | stale | history | empty
    is_reference INTEGER NOT NULL DEFAULT 0,
    codv TEXT,
    changed_on TEXT
);
CREATE INDEX IF NOT EXISTS idx_hashes_import ON hashes(import_id, bname);
CREATE INDEX IF NOT EXISTS idx_hashes_value ON hashes(kind, value);

-- Cracks are bound to the hash value, not to a snapshot: they survive re-imports.
CREATE TABLE IF NOT EXISTS cracks (
    hash_kind TEXT NOT NULL,
    hash_value TEXT NOT NULL,
    password TEXT NOT NULL,
    pw_encoding TEXT NOT NULL DEFAULT 'utf-8',  -- codec that round-trips the password bytes
    source TEXT,
    imported_at TEXT NOT NULL,
    PRIMARY KEY (hash_kind, hash_value)
);

CREATE TABLE IF NOT EXISTS suim_imports (
    id INTEGER PRIMARY KEY,
    system_id INTEGER REFERENCES systems(id) ON DELETE CASCADE,
    mandt TEXT,
    tcode TEXT,
    source_name TEXT,
    file_sha256 TEXT,
    announced_count INTEGER,
    row_count INTEGER,
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_tcodes (
    suim_import_id INTEGER NOT NULL REFERENCES suim_imports(id) ON DELETE CASCADE,
    bname TEXT NOT NULL,
    tcode TEXT NOT NULL,
    PRIMARY KEY (suim_import_id, bname, tcode)
);

CREATE TABLE IF NOT EXISTS params (
    system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT,
    imported_at TEXT NOT NULL,
    PRIMARY KEY (system_id, name)
);

CREATE VIEW IF NOT EXISTS current_imports AS
    SELECT i.* FROM imports i
    WHERE i.id = (SELECT MAX(j.id) FROM imports j WHERE j.system_id = i.system_id AND j.mandt = i.mandt);

CREATE VIEW IF NOT EXISTS current_users AS
    SELECT u.*, ci.system_id AS system_id, s.sid AS sid, s.label AS system_label
    FROM users u
    JOIN current_imports ci ON ci.id = u.import_id
    JOIN systems s ON s.id = ci.system_id;
"""


def validate_name(name: str) -> str:
    if not _NAME_RE.match(name):
        raise WorkspaceError(f"invalid workspace name {name!r} (letters, digits, '.', '_', '-')")
    return name


def resolve_path(workspace: str | None, base_dir: Path = DEFAULT_DIR) -> Path:
    """Workspace argument -> database path.

    A value ending in ``.db`` or containing a path separator is a path; otherwise it is a name
    under ``./workspaces/``. Without a value, ``$SAPERLIPOPETTE_WORKSPACE`` is used, then the only
    workspace present in ``./workspaces/`` if there is exactly one.
    """
    value = workspace or os.environ.get(ENV_WORKSPACE)
    if value:
        if value.endswith(".db") or os.sep in value or "/" in value:
            return Path(value).expanduser()
        return base_dir / f"{validate_name(value)}.db"
    current = get_current(base_dir)
    if current and (base_dir / f"{current}.db").exists():
        return base_dir / f"{current}.db"
    existing = sorted(base_dir.glob("*.db")) if base_dir.is_dir() else []
    if len(existing) == 1:
        return existing[0]
    if not existing:
        raise WorkspaceError("no workspace: create one with 'saperlipopette workspace create <name>'")
    names = ", ".join(p.stem for p in existing)
    raise WorkspaceError(
        f"several workspaces ({names}): pick one with 'workspace use <name>', --workspace/-w "
        f"or ${ENV_WORKSPACE}"
    )


def output_dir(db_path: Path) -> Path:
    """Folder holding generated files for this workspace (hashes, wordlists, reports)."""
    return db_path.with_suffix("")


def connect(db_path: Path, create: bool = False) -> sqlite3.Connection:
    if not create and not db_path.exists():
        raise WorkspaceError(f"workspace not found: {db_path}")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    init_schema(conn)
    return conn


# Columns added after schema v1 was first created: (table, column, type).
MIGRATIONS = [
    ("users", "anomalies", "TEXT"),
    ("cracks", "pw_encoding", "TEXT NOT NULL DEFAULT 'utf-8'"),
]


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    for table, column, sqltype in MIGRATIONS:
        existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {sqltype}")
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
    )
    conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('created_at', ?)", (now_iso(),))
    conn.commit()


def create_workspace(name_or_path: str, base_dir: Path = DEFAULT_DIR) -> Path:
    path = resolve_path(name_or_path, base_dir)
    if path.exists():
        raise WorkspaceError(f"workspace already exists: {path}")
    connect(path, create=True).close()
    return path


def list_workspaces(base_dir: Path = DEFAULT_DIR) -> list[Path]:
    return sorted(base_dir.glob("*.db")) if base_dir.is_dir() else []


def delete_workspace(db_path: Path) -> tuple[Path, Path | None]:
    """Delete a workspace: its database (+ sidecar journals) and its output folder. Irreversible."""
    if not db_path.exists():
        raise WorkspaceError(f"workspace not found: {db_path}")
    out = output_dir(db_path)
    removed_out = out if out.is_dir() else None
    if removed_out is not None:
        shutil.rmtree(out)
    db_path.unlink()
    for sfx in ("-journal", "-wal", "-shm"):
        side = db_path.with_name(db_path.name + sfx)
        if side.exists():
            side.unlink()
    return db_path, removed_out


def get_current(base_dir: Path = DEFAULT_DIR) -> str | None:
    """The active workspace name stored in ``workspaces/.current``, or ``None``."""
    f = base_dir / CURRENT_FILE
    if not f.exists():
        return None
    name = f.read_text(encoding="utf-8").strip()
    try:
        return validate_name(name) if name else None
    except WorkspaceError:
        return None


def set_current(name: str, base_dir: Path = DEFAULT_DIR) -> None:
    validate_name(name)
    if not (base_dir / f"{name}.db").exists():
        raise WorkspaceError(f"workspace not found: {base_dir / (name + '.db')}")
    base_dir.mkdir(parents=True, exist_ok=True)
    (base_dir / CURRENT_FILE).write_text(name + "\n", encoding="utf-8")


def clear_current(base_dir: Path = DEFAULT_DIR) -> None:
    f = base_dir / CURRENT_FILE
    if f.exists():
        f.unlink()


def get_or_create_system(conn: sqlite3.Connection, sid: str, label: str = "") -> int:
    row = conn.execute("SELECT id FROM systems WHERE sid = ? AND label = ?", (sid, label)).fetchone()
    if row:
        return int(row["id"])
    cur = conn.execute(
        "INSERT INTO systems(sid, label, created_at) VALUES (?, ?, ?)", (sid, label, now_iso())
    )
    return int(cur.lastrowid)  # type: ignore[arg-type]


def find_system(conn: sqlite3.Connection, sid: str, label: str = "") -> int | None:
    row = conn.execute("SELECT id FROM systems WHERE sid = ? AND label = ?", (sid, label)).fetchone()
    return int(row["id"]) if row else None
