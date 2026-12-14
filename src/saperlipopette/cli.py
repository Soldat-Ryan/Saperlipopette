"""Command-line interface (Typer)."""

import csv
import json
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer

from saperlipopette import (
    __version__,
    db,
    detect,
    exporter,
    history,
    importer,
    params,
    potfile,
    queries,
    reportdata,
    rights,
    wordlists,
)
from saperlipopette.cracking import Tool
from saperlipopette.findings import compute_findings
from saperlipopette.hashes import ROLES, STATUSES, Role
from saperlipopette.parsers.suim import SuimParseError
from saperlipopette.parsers.usr02 import USR02_FORMATS, ParseError
from saperlipopette.render import (
    console,
    error,
    exploitability_summary,
    file_header,
    findings_table,
    info,
    plan_header,
    render_diff,
    render_export,
    render_params,
    render_potfile,
    render_stats,
    render_suim,
    success,
    t,
    users_table,
    warn,
)
from saperlipopette.reports import build_excel, build_html
from saperlipopette.scoring import compute_scores
from saperlipopette.textio import read_text_file

WORDLIST_KINDS = ("cracked", "escalate", "context", "defaults")
REPORT_KINDS = ("excel", "html")

app = typer.Typer(
    name="saperlipopette",
    help="Exploit SAP USR02 dumps from authorized pentests: snapshots, hashes, cracking workflow, reports.",
    no_args_is_help=True,
    add_completion=True,
)
workspace_app = typer.Typer(help="Manage workspaces (one SQLite file per client).", no_args_is_help=True)
import_app = typer.Typer(help="Import SAP exports into the workspace.", no_args_is_help=True)
hashes_app = typer.Typer(help="Export hashes for cracking.", no_args_is_help=True)
app.add_typer(workspace_app, name="workspace")
app.add_typer(import_app, name="import")
app.add_typer(hashes_app, name="hashes")

KNOWN_ERRORS = (db.WorkspaceError, ParseError, SuimParseError, importer.ImportFailure)


class State:
    workspace: Optional[str] = None


state = State()


def _version(value: bool) -> None:
    if value:
        console.print(f"saperlipopette {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    workspace: Annotated[
        Optional[str],
        typer.Option(
            "--workspace",
            "-w",
            help=f"Workspace name (./workspaces/<name>.db) or path to a .db file. Env: {db.ENV_WORKSPACE}.",
        ),
    ] = None,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
) -> None:
    state.workspace = workspace


def _open():
    path = db.resolve_path(state.workspace)
    return path, db.connect(path)


def _fail(exc: Exception) -> None:
    error(str(exc))
    if isinstance(exc, (ParseError, SuimParseError)):
        info("to share this file for debugging without leaking data: saperlipopette anonymize <file>")
    raise typer.Exit(1)


# --------------------------------------------------------------------------- workspace


@workspace_app.command("create")
def workspace_create(
    name: Annotated[str, typer.Argument(help="Workspace (client) name.")],
    use: Annotated[
        bool, typer.Option("--use/--no-use", help="Also make it the active workspace (default).")
    ] = True,
) -> None:
    """Create a workspace and make it active (like Metasploit's `workspace -a`)."""
    try:
        path = db.create_workspace(name)
        activated = False
        if use and path.parent == db.DEFAULT_DIR:
            db.set_current(path.stem)
            activated = True
    except KNOWN_ERRORS as exc:
        _fail(exc)
    success(f"workspace created and active: {path}" if activated else f"workspace created: {path}")


@workspace_app.command("list")
def workspace_list() -> None:
    """List workspaces in ./workspaces/."""
    paths = db.list_workspaces()
    if not paths:
        info("no workspace in ./workspaces/")
        return
    current = db.get_current()
    for p in paths:
        mark = "*" if p.stem == current else " "
        console.print(f"{mark} ", t(f"{p.stem}  ({p})"), sep="")


@workspace_app.command("use")
def workspace_use(
    name: Annotated[Optional[str], typer.Argument(help="Workspace to activate (omit to show it).")] = None,
) -> None:
    """Set (or show) the active workspace, stored in ./workspaces/.current."""
    if name is None:
        current = db.get_current()
        info(f"current workspace: {current}" if current else "no current workspace set")
        return
    try:
        db.set_current(name)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    success(f"current workspace: {name}")


@workspace_app.command("info")
def workspace_info(
    name: Annotated[Optional[str], typer.Argument(help="Workspace name (defaults to --workspace).")] = None,
) -> None:
    """Show systems, clients and snapshots of a workspace."""
    try:
        path = db.resolve_path(name or state.workspace)
        conn = db.connect(path)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    from rich.table import Table

    console.print(t(f"Workspace: {path}", "bold"))
    table = Table(header_style="bold")
    for col in ("Import", "SID", "Label", "Client", "Accounts", "Format", "Source", "Imported at", "Current"):
        table.add_column(col)
    current = {r["id"] for r in conn.execute("SELECT id FROM current_imports")}
    rows = conn.execute(
        "SELECT i.*, s.sid, s.label FROM imports i JOIN systems s ON s.id = i.system_id"
        " ORDER BY s.sid, i.mandt, i.id"
    ).fetchall()
    for r in rows:
        table.add_row(
            str(r["id"]), r["sid"], r["label"], r["mandt"], str(r["row_count"]), r["format"],
            t(r["source_name"]), r["imported_at"], "yes" if r["id"] in current else "",
        )  # fmt: skip
    console.print(table)
    cracks = conn.execute("SELECT COUNT(*) FROM cracks").fetchone()[0]
    info(f"{len(rows)} snapshot(s), {cracks} crack(s) stored")


@workspace_app.command("delete")
def workspace_delete(
    name: Annotated[Optional[str], typer.Argument(help="Workspace name (defaults to --workspace).")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete a workspace: its database and its generated output folder. Irreversible."""
    try:
        path = db.resolve_path(name or state.workspace)
        conn = db.connect(path)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    n_sys = conn.execute("SELECT COUNT(*) FROM systems").fetchone()[0]
    n_snap = conn.execute("SELECT COUNT(*) FROM imports").fetchone()[0]
    n_cracks = conn.execute("SELECT COUNT(*) FROM cracks").fetchone()[0]
    conn.close()
    out = db.output_dir(path)
    warn(f"About to delete workspace '{path.stem}' (cannot be undone):")
    console.print("  ", t(f"database       {path}"), sep="")
    if out.is_dir():
        console.print("  ", t(f"output folder  {out}/ (hashes, wordlists, reports)"), sep="")
    console.print("  ", t(f"{n_sys} system(s), {n_snap} snapshot(s), {n_cracks} crack(s)"), sep="")
    if not yes:
        if not sys.stdin.isatty():
            _fail(db.WorkspaceError("non-interactive session: pass --yes to confirm the deletion"))
        if not typer.confirm("Delete permanently?"):
            info("cancelled")
            return
    try:
        removed_db, removed_out = db.delete_workspace(path)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    if db.get_current() == path.stem:
        db.clear_current()
    msg = f"workspace deleted: {removed_db}"
    if removed_out:
        msg += f" (+ {removed_out}/)"
    success(msg)


# --------------------------------------------------------------------------- import usr02


@import_app.command("usr02")
def import_usr02(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="USR02 export.")],
    sid: Annotated[str, typer.Option("--sid", help="SAP system ID (3 characters).")],
    mandant: Annotated[
        Optional[str],
        typer.Option("--mandant", "-m", help="Client. Required when the export has no MANDT column."),
    ] = None,
    label: Annotated[str, typer.Option("--label", help="Instance label (same SID, several systems).")] = "",
    fmt: Annotated[
        str, typer.Option("--format", "-f", help=f"auto, {', '.join(USR02_FORMATS)}.", case_sensitive=False)
    ] = "auto",
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the diff, write nothing.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Import even if an identical snapshot exists.")
    ] = False,
    max_rows: Annotated[int, typer.Option("--max-rows", help="Rows per diff section (0 = all).")] = 25,
) -> None:
    """Import a USR02 export (SE16, SE16N, SE17, SE17 tab-separated, CSV), format auto-detected."""
    try:
        _, conn = _open()
        plans = importer.prepare_usr02_import(conn, file, sid, mandant, label, fmt)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    if plans:
        file_header(plans[0])
    for plan in plans:
        plan_header(plan)
        if plan.identical_to:
            ident = plan.identical_to
            msg = (
                f"identical snapshot already imported on {ident['imported_at']} "
                f"(import #{ident['id']}, {ident['source_name']})"
            )
            if not force:
                warn(msg + ": skipped (use --force to import anyway)")
                continue
            warn(msg + ": importing anyway (--force)")
        render_diff(plan.diff, max_rows)
        if dry_run:
            info("dry run: nothing written")
            continue
        if not yes:
            if not sys.stdin.isatty():
                _fail(importer.ImportFailure("non-interactive session: use --yes to confirm the import"))
            if not typer.confirm(
                f"Write snapshot {plan.sid} client {plan.mandt} ({plan.row_count} accounts)?"
            ):
                info("cancelled")
                continue
        import_id = importer.apply_import(conn, plan)
        n_hashes = sum(1 for h in plan.hashes if h.value)
        success(f"import #{import_id} written: {plan.row_count} account(s), {n_hashes} hash(es)")
        n_default = queries.default_password_count(plan.hashes)
        if n_default:
            warn(f"{n_default} account(s) still use a known default password (offline check)")


# --------------------------------------------------------------------------- import ush02


@import_app.command("ush02")
def import_ush02(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="USH02 export.")],
    sid: Annotated[str, typer.Option("--sid", help="SAP system ID (3 characters).")],
    mandant: Annotated[
        Optional[str], typer.Option("--mandant", "-m", help="Client (if the export has no MANDT).")
    ] = None,
    label: Annotated[str, typer.Option("--label", help="Instance label.")] = "",
) -> None:
    """Import USH02 (password change history). Previous hashes are added as 'history'."""
    try:
        _, conn = _open()
        res = history.import_ush02(conn, file, sid, mandant, label)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    for w in res.warnings:
        warn(w)
    success(
        f"USH02: {res.rows} row(s) read, {res.hashes_added} history hash(es) added to "
        f"{res.accounts} account(s)"
    )


# --------------------------------------------------------------------------- import suim / params


@import_app.command("suim")
def import_suim_cmd(
    files: Annotated[list[Path], typer.Argument(exists=True, dir_okay=False, help="SUIM export(s).")],
    sid: Annotated[
        Optional[str], typer.Option("--sid", help="Force/verify the SID (default: from header).")
    ] = None,
    mandant: Annotated[
        Optional[str], typer.Option("--mandant", "-m", help="Force/verify the client.")
    ] = None,
    label: Annotated[str, typer.Option("--label", help="Instance label.")] = "",
) -> None:
    """Import SUIM exports (users authorized for a transaction). SID/client read from the header."""
    try:
        _, conn = _open()
        for file in files:
            res = rights.import_suim(conn, file, sid, mandant, label)
            render_suim(file.name, res)
    except KNOWN_ERRORS as exc:
        _fail(exc)


@import_app.command("params")
def import_params_cmd(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="RZ11/RSPARAM export.")],
    sid: Annotated[str, typer.Option("--sid", help="SAP system ID.")],
    label: Annotated[str, typer.Option("--label", help="Instance label.")] = "",
) -> None:
    """Import password-policy parameters (RZ11/RSPARAM). Experimental: confirm against a real export."""
    try:
        _, conn = _open()
        res = params.import_params(conn, file, sid, label)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    render_params(file.name, res)


@import_app.command("auto")
def import_auto(
    files: Annotated[list[Path], typer.Argument(exists=True, dir_okay=False, help="Any SAP exports.")],
    sid: Annotated[
        Optional[str],
        typer.Option("--sid", help="Force one SID for every USR02/USH02 file (else inferred or asked)."),
    ] = None,
    mandant: Annotated[
        Optional[str],
        typer.Option("--mandant", "-m", help="Force the client for exports with no MANDT (else asked)."),
    ] = None,
    label: Annotated[str, typer.Option("--label", help="Instance label.")] = "",
    fmt: Annotated[str, typer.Option("--format", "-f", help="USR02 format override.")] = "auto",
    force: Annotated[bool, typer.Option("--force", help="Re-import identical USR02 snapshots.")] = False,
) -> None:
    """Import many files at once, auto-detecting each type (USR02, USH02, SUIM, params).

    A batch may mix several systems (prod, preprod, dev). The SID is read from a SUIM/params
    header when present; USR02/USH02 do not carry it, so it is taken from --sid or, in an
    interactive terminal, asked per file (the previous answer is offered as the default). The
    client is read from USR02/USH02 data; exports with no MANDT column (e.g. SE16N) are asked
    for a client. In a non-interactive run a missing SID or client is an error, never a prompt.
    """
    from rich.table import Table

    try:
        _, conn = _open()
    except KNOWN_ERRORS as exc:
        _fail(exc)

    interactive = sys.stdin.isatty()
    tfs = {f: read_text_file(f) for f in files}
    kinds = {f: detect.detect_import_kind(tf) for f, tf in tfs.items()}

    state = {"last_sid": sid or ""}
    mandant_by_sid: dict[str, str] = {}

    def ask_sid(fname: str) -> str:
        while True:
            ans = typer.prompt(f"  SID for {fname}", default=state["last_sid"] or None).strip()
            try:
                importer.validate_sid(ans)
            except KNOWN_ERRORS as exc:
                warn(str(exc))
                continue
            state["last_sid"] = ans
            return ans

    def ask_mandant(fname: str, for_sid: str) -> str:
        while True:
            ans = typer.prompt(
                f"  client (mandant) for {fname} (SID {for_sid})",
                default=mandant_by_sid.get(for_sid) or None,
            ).strip()
            try:
                m = importer.validate_mandant(ans)
            except KNOWN_ERRORS as exc:
                warn(str(exc))
                continue
            if m is None:
                warn("a client is required for this export")
                continue
            mandant_by_sid[for_sid] = m
            return m

    def resolve_sid(f: Path, kind: str) -> str:
        if sid:
            return sid
        inferred = detect.infer_sid(tfs[f], kind)
        if inferred:
            return inferred
        if interactive:
            return ask_sid(f.name)
        raise importer.ImportFailure("no SID found (pass --sid)")

    def mandant_retry(call, fname: str, for_sid: str):
        try:
            return call(mandant or mandant_by_sid.get(for_sid))
        except importer.ImportFailure as exc:
            if "MANDT" in str(exc) and interactive:
                return call(ask_mandant(fname, for_sid))
            raise

    # USR02 first so USH02/SUIM can match the current snapshot.
    order = {"usr02": 0, "ush02": 1, "suim": 2, "params": 3, "unknown": 9}
    rows: list[tuple[str, str, str, str]] = []
    for f in sorted(files, key=lambda f: order.get(kinds[f], 9)):
        kind = kinds[f]
        type_label = kind
        row_sid = ""
        try:
            if kind == "usr02":
                row_sid = resolve_sid(f, kind)
                plans = mandant_retry(
                    lambda m, f=f, s=row_sid: importer.prepare_usr02_import(conn, f, s, m, label, fmt),
                    f.name,
                    row_sid,
                )
                stored, clients = 0, set()
                for plan in plans:
                    clients.add(plan.mandt)
                    if plan.identical_to and not force:
                        continue
                    importer.apply_import(conn, plan)
                    stored += plan.row_count
                status = (
                    f"{stored} account(s)" if stored else "identical snapshot, skipped"
                ) + f" · client {', '.join(sorted(clients))}"
                if plans:
                    type_label = f"usr02 · {plans[0].format.upper()}"
            elif kind == "ush02":
                row_sid = resolve_sid(f, kind)
                res = mandant_retry(
                    lambda m, f=f, s=row_sid: history.import_ush02(conn, f, s, m, label),
                    f.name,
                    row_sid,
                )
                status = f"{res.hashes_added} history hash(es) → {res.accounts} account(s)"
            elif kind == "suim":
                res = rights.import_suim(conn, f, sid, None, label)
                row_sid = sid or detect.infer_sid(tfs[f]) or ""
                what = (
                    f"user {res.bname}: {res.row_count} tcode(s)"
                    if res.bname
                    else f"{res.tcode}: {res.row_count} user(s)"
                )
                status = f"{what} · client {res.mandt}"
            elif kind == "params":
                row_sid = resolve_sid(f, kind)
                res = params.import_params(conn, f, row_sid, label)
                status = f"{len(res.params)} param(s) · system-wide (no client)"
            else:
                status = "skipped (type not recognized)"
        except KNOWN_ERRORS as exc:
            status = f"ERROR: {exc}"
        rows.append((f.name, type_label, row_sid, status))

    sids_seen = sorted({s for _, _, s, _ in rows if s})
    title = f"Auto-import · {len(files)} file(s)" + (f" · SID {', '.join(sids_seen)}" if sids_seen else "")
    table = Table(title=title, header_style="bold")
    table.add_column("File")
    table.add_column("Type")
    table.add_column("SID")
    table.add_column("Result")
    for name, kind, rsid, status in rows:
        table.add_row(t(name), kind, rsid or "?", t(status))
    console.print(table)


# --------------------------------------------------------------------------- potfile


@app.command("potfile")
def potfile_cmd(
    files: Annotated[
        Optional[list[Path]],
        typer.Argument(help="Potfile(s). Default: the hashcat/john potfiles present on this system."),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="auto, hashcat, john.", case_sensitive=False)
    ] = "auto",
) -> None:
    """Import hashcat and/or john potfiles. Cracks are stored by hash value.

    With no path given, imports the standard hashcat and john potfiles that exist on this system.
    """
    if not files:
        files = [p for p in potfile.default_potfile_paths() if p.exists()]
        if not files:
            cands = ", ".join(str(p) for p in potfile.default_potfile_paths())
            _fail(db.WorkspaceError(f"no potfile given and none found at: {cands}"))
        info("using default potfile(s): " + ", ".join(str(f) for f in files))
    try:
        _, conn = _open()
        for file in files:
            if not file.exists():
                _fail(db.WorkspaceError(f"potfile not found: {file}"))
            res = potfile.import_potfile(conn, file, fmt)
            render_potfile(file.name, res)
    except KNOWN_ERRORS as exc:
        _fail(exc)


# --------------------------------------------------------------------------- hashes export


@hashes_app.command("export")
def hashes_export(
    tool: Annotated[
        str, typer.Option("--tool", help="hashcat, john or both.", case_sensitive=False)
    ] = "both",
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    mandant: Annotated[Optional[str], typer.Option("--mandant", "-m", help="Only this client.")] = None,
    role: Annotated[
        Optional[list[str]],
        typer.Option("--role", help=f"Restrict to role(s), repeatable: {', '.join(ROLES[:4])}."),
    ] = None,
) -> None:
    """Export every non-empty, not-yet-cracked hash, one file per kind/variant/role."""
    tools = {
        "both": (Tool.HASHCAT, Tool.JOHN),
        "hashcat": (Tool.HASHCAT,),
        "john": (Tool.JOHN,),
    }.get(tool.lower())
    if tools is None:
        _fail(ValueError(f"unknown tool {tool!r} (hashcat, john, both)"))
    for r in role or []:
        if r not in ROLES:
            _fail(ValueError(f"unknown role {r!r} (expected: {', '.join(ROLES[:4])})"))
    roles = tuple(Role(r) for r in role) if role else exporter.EXPORT_ROLES
    try:
        path, conn = _open()
        res = exporter.export_hashes(conn, path, tools, sid, mandant, roles)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    render_export(res)


# --------------------------------------------------------------------------- wordlist


@app.command("wordlist")
def wordlist_cmd(
    kind: Annotated[str, typer.Argument(help=f"One of: {', '.join(WORDLIST_KINDS)}.")],
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    role: Annotated[
        Optional[list[str]],
        typer.Option("--role", help="For 'cracked': restrict to hashes of role(s)."),
    ] = None,
    user_passwords: Annotated[
        bool, typer.Option("--user-passwords", help="Also write a BNAME:password file.")
    ] = False,
    hide_pwd: Annotated[
        bool, typer.Option("--hide-pwd", help="Mask passwords (user:password file).")
    ] = False,
) -> None:
    """Generate a wordlist: cracked, escalate, context or defaults."""
    if kind not in WORDLIST_KINDS:
        _fail(ValueError(f"unknown wordlist {kind!r} (expected: {', '.join(WORDLIST_KINDS)})"))
    for r in role or []:
        if r not in ROLES:
            _fail(ValueError(f"unknown role {r!r}"))
    try:
        path, conn = _open()
        if kind == "cracked":
            roles = tuple(Role(r) for r in role) if role else None
            res = wordlists.wordlist_cracked(conn, path, sid, roles)
        elif kind == "escalate":
            res = wordlists.wordlist_escalate(conn, path, sid)
        elif kind == "context":
            res = wordlists.wordlist_context(conn, path, sid)
        else:
            res = wordlists.wordlist_defaults(conn, path, sid)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    success(f"{kind}: {res.count} entr(ies) -> {res.path}")
    for name, extra in res.extra.items():
        info(f"  {name}: {extra}")
    if kind == "escalate" and res.count:
        wl = res.path
        ro = f" -r {res.extra['rules']}" if "rules" in res.extra else ""
        psh_files = sorted(db.output_dir(path).glob("*/hashes/*.pwdsaltedhash.*"))
        console.print("\nCrack the PWDSALTEDHASH with it to recover the full password:", style="bold")
        if psh_files:
            for f in psh_files:
                mode = "35000" if "512" in f.name else "10300"
                console.print(f"  hashcat -a 0 -m {mode} {f} {wl}{ro}", style="cyan")
                console.print(f"  john --format=saph --wordlist={wl} {f}", style="cyan")
        else:
            console.print(
                f"  hashcat -a 0 -m 10300 <pwdsaltedhash file> {wl}{ro}   (run 'hashes export' first)",
                style="cyan",
            )
    if user_passwords:
        up = wordlists.export_user_passwords(conn, path, sid, hide_pwd)
        success(f"user:password: {up.count} account(s) -> {up.path}")


# --------------------------------------------------------------------------- users / stats / diff


@app.command("users")
def users_cmd(
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    mandant: Annotated[Optional[str], typer.Option("--mandant", "-m", help="Only this client.")] = None,
    active_only: Annotated[bool, typer.Option("--active-only", help="Unlocked and within validity.")] = False,
    dialog_only: Annotated[bool, typer.Option("--dialog-only", help="Dialog users (USTYP A) only.")] = False,
    pwned_only: Annotated[
        bool,
        typer.Option("--pwned-only", help="Accounts with a cracked (proven) password."),
    ] = False,
    status: Annotated[
        Optional[list[str]],
        typer.Option("--status", "-s", help=f"Filter on status (repeatable): {', '.join(STATUSES)}."),
    ] = None,
    suspicious_names: Annotated[
        bool,
        typer.Option(
            "--suspicious-names", help="Look-alike accounts and unusual names (leading space, invisible...)."
        ),
    ] = False,
    anomalies: Annotated[
        bool, typer.Option("--anomalies", help="Any anomaly: names (look-alikes...) or fields.")
    ] = False,
    unsafe_salt: Annotated[
        bool,
        typer.Option("--unsafe-salt", help="BCODE/PASSCODE not exportable (BNAME unusable as salt)."),
    ] = False,
    user: Annotated[
        Optional[list[str]],
        typer.Option("--user", "-u", help="Only accounts whose BNAME contains this (repeatable)."),
    ] = None,
    hide_pwd: Annotated[bool, typer.Option("--hide-pwd", help="Mask passwords.")] = False,
    limit: Annotated[int, typer.Option("--limit", help="Show at most N accounts (0 = all).")] = 0,
) -> None:
    """List accounts of the current snapshots with their status."""
    for s in status or []:
        if s not in STATUSES:
            _fail(ValueError(f"unknown status {s!r} (expected: {', '.join(STATUSES)})"))
    try:
        _, conn = _open()
        users = queries.filter_users(
            queries.load_users(conn, sid, mandant),
            active_only,
            dialog_only,
            pwned_only,
            status,
            suspicious_names,
            anomalies,
            unsafe_salt,
            bnames=user,
        )
    except KNOWN_ERRORS as exc:
        _fail(exc)
    total = len(users)
    if limit:
        users = users[:limit]
    smap = {(sc.user.sid, sc.user.mandt, sc.bname): sc for sc in compute_scores(conn, sid, mandant)}
    shown_scored = [smap[k] for u in users if (k := (u.sid, u.mandt, u.bname)) in smap]
    latest_crack = conn.execute("SELECT MAX(imported_at) FROM cracks").fetchone()[0]
    console.print(exploitability_summary(shown_scored))
    console.print(users_table(users, hide_pwd, new_since=latest_crack))
    info(f"{len(users)} account(s) shown out of {total} matching")


@app.command("stats")
def stats_cmd(
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    mandant: Annotated[Optional[str], typer.Option("--mandant", "-m", help="Only this client.")] = None,
) -> None:
    """Statistics per system and client (current snapshots)."""
    try:
        _, conn = _open()
        stats = queries.compute_stats(conn, sid, mandant)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    if not stats:
        info("nothing imported yet")
        return
    render_stats(stats)


FINDINGS_FORMATS = ("table", "json", "csv")


@app.command("findings")
def findings_cmd(
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    mandant: Annotated[Optional[str], typer.Option("--mandant", "-m", help="Only this client.")] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-f", help=f"{', '.join(FINDINGS_FORMATS)}.", case_sensitive=False),
    ] = "table",
    lang: Annotated[str, typer.Option("--lang", help="table/json text language: en or fr.")] = "en",
    max_items: Annotated[int, typer.Option("--max-items", help="Example accounts kept per finding.")] = 50,
) -> None:
    """Security and data-quality findings for the current snapshots (table, JSON or CSV)."""
    fmt = fmt.lower()
    if fmt not in FINDINGS_FORMATS:
        _fail(ValueError(f"unknown format {fmt!r} (expected: {', '.join(FINDINGS_FORMATS)})"))
    try:
        _, conn = _open()
        findings = compute_findings(conn, sid, mandant, max_items=max_items, lang=lang)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    if fmt == "json":
        payload = [
            {
                "key": f.key,
                "severity": f.severity,
                "title": f.title,
                "count": f.count,
                "items": f.items,
                "note": f.note,
                "owasp": f.owasp,
                "owasp_url": f.owasp_url,
            }
            for f in findings
        ]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif fmt == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(["severity", "key", "count", "title", "note", "owasp", "items"])
        for f in findings:
            w.writerow([f.severity, f.key, f.count, f.title, f.note, f.owasp, " | ".join(f.items)])
    else:
        console.print(findings_table(findings))
        info(f"{len(findings)} finding(s)")


@app.command("diff")
def diff_cmd(
    sid: Annotated[str, typer.Option("--sid", help="SID.")],
    mandant: Annotated[str, typer.Option("--mandant", "-m", help="Client.")],
    label: Annotated[str, typer.Option("--label", help="Instance label.")] = "",
    from_id: Annotated[Optional[int], typer.Option("--from", help="Older import id.")] = None,
    to_id: Annotated[Optional[int], typer.Option("--to", help="Newer import id.")] = None,
    max_rows: Annotated[int, typer.Option("--max-rows", help="Rows per section (0 = all).")] = 25,
) -> None:
    """Diff two snapshots (default: the last two of this SID/client)."""
    try:
        _, conn = _open()
        system_id = db.find_system(conn, importer.validate_sid(sid), label)
        mandt = importer.validate_mandant(mandant)
        if system_id is None:
            raise importer.ImportFailure(f"unknown system {sid}{'/' + label if label else ''}")
        if to_id is None:
            last = importer.latest_import(conn, system_id, mandt or "")
            if last is None:
                raise importer.ImportFailure("no snapshot for this system/client")
            to_id = last["id"]
        if from_id is None:
            prev = importer.latest_import(conn, system_id, mandt or "", before=to_id)
            if prev is None:
                raise importer.ImportFailure("only one snapshot: nothing to compare")
            from_id = prev["id"]
        diff = importer.diff_imports(conn, from_id, to_id)
    except KNOWN_ERRORS as exc:
        _fail(exc)
    info(f"diff import #{from_id} -> #{to_id}")
    render_diff(diff, max_rows)


@app.command("report")
def report_cmd(
    kind: Annotated[str, typer.Argument(help="excel or html.")],
    output: Annotated[Optional[Path], typer.Option("--output", "-o", help="Output file.")] = None,
    sid: Annotated[Optional[str], typer.Option("--sid", help="Only this SID.")] = None,
    mandant: Annotated[Optional[str], typer.Option("--mandant", "-m", help="Only this client.")] = None,
    hide_pwd: Annotated[bool, typer.Option("--hide-pwd", help="Mask passwords.")] = False,
    split: Annotated[
        bool,
        typer.Option("--split", help="HTML only: one file per SID/client instead of one page."),
    ] = False,
    lang: Annotated[str, typer.Option("--lang", help="Report language: en or fr.")] = "en",
) -> None:
    """Generate the report: Excel (styled sheets + charts) or standalone offline HTML."""
    if kind not in REPORT_KINDS:
        _fail(ValueError(f"unknown report {kind!r} (expected: {', '.join(REPORT_KINDS)})"))
    try:
        path, conn = _open()
        data = reportdata.assemble(conn, sid, mandant, hide_pwd=hide_pwd, lang=lang)
        default = db.output_dir(path) / (f"report.{'xlsx' if kind == 'excel' else 'html'}")
        out = output or default
        out.parent.mkdir(parents=True, exist_ok=True)
        if kind == "html" and split:
            built = []
            for s_sid, s_mandt in data.systems:
                sub = reportdata.assemble(conn, s_sid, s_mandt, hide_pwd=hide_pwd, lang=lang)
                sub_out = out.with_name(f"{out.stem}-{s_sid}-{s_mandt}{out.suffix}")
                build_html(sub, sub_out)
                built.append(sub_out)
        else:
            built = [build_excel(data, out) if kind == "excel" else build_html(data, out)]
    except KNOWN_ERRORS as exc:
        _fail(exc)
    for b in built:
        success(f"{kind} report written: {b}")
    info(f"{data.total_accounts} account(s), {data.total_cracked} cracked, {len(data.findings)} finding(s)")
    if kind == "html" and not split and data.total_accounts > 10_000:
        warn(
            f"{data.total_accounts} accounts in one HTML page can be heavy to open; consider "
            "'report html --split' (one page per SID/client) or the Excel report."
        )


@app.command("anonymize")
def anonymize_cmd(
    files: Annotated[list[Path], typer.Argument(help="Export file(s) to anonymize.")],
    out: Annotated[
        Optional[Path],
        typer.Option(
            "--out", "-o", help="Output path (one input file only). Default: <name>.anon<ext> next to source."
        ),
    ] = None,
) -> None:
    """Write a structure-only copy of an export, safe to share when a file fails to parse.

    Keeps everything a parser sees -- headers, column labels, delimiters, widths, separators,
    control characters and anomalies -- and replaces every value (user names, hashes, SIDs, client
    numbers, full names, dates) with same-length placeholders. No real data survives. The source is
    never overwritten; review the output before sharing.
    """
    from saperlipopette.anonymize import structure_only

    if out is not None and len(files) > 1:
        _fail(ValueError("--out takes a single input file; omit it to anonymize several"))
    for file in files:
        if not file.exists():
            _fail(db.WorkspaceError(f"file not found: {file}"))
        dest = out if out is not None else file.with_suffix(f".anon{file.suffix}")
        if dest.resolve() == file.resolve():
            _fail(ValueError(f"refusing to overwrite the source: {file}"))
        tf = read_text_file(file)
        anon = structure_only(tf.text)
        try:
            dest.write_text(anon, encoding=tf.encoding)
        except (LookupError, UnicodeEncodeError):
            dest.write_text(anon, encoding="utf-8")
        success(f"anonymized -> {dest}")
    warn("structure-only: check the output before sharing")


def main() -> None:
    app()
