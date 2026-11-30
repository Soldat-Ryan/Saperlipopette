"""Terminal rendering (rich). Colors exist only here, never in stored data."""

from __future__ import annotations

from collections.abc import Iterable

from rich.console import Console
from rich.table import Table
from rich.text import Text

from saperlipopette.hashes import Status
from saperlipopette.importer import Diff, ImportPlan
from saperlipopette.queries import SystemStats, UserView, mask_password
from saperlipopette.textio import printable

console = Console()
err_console = Console(stderr=True)

STATUS_STYLE = {
    Status.CRACKED: "bold red",
    Status.PARTIAL: "yellow",
    Status.TO_CRACK: "cyan",
    Status.PASSWORD_DISABLED: "magenta",
    Status.NA: "dim",
}
TYPE_STYLE = {"A": "green", "B": "yellow", "C": "yellow", "S": "yellow", "L": "dim"}


def t(value: object, style: str = "") -> Text:
    return Text(printable("" if value is None else str(value)), style=style)


def error(msg: str) -> None:
    err_console.print(Text(f"[!] {msg}", style="bold red"))


def warn(msg: str) -> None:
    err_console.print(Text(f"[~] {msg}", style="yellow"))


def info(msg: str) -> None:
    err_console.print(Text(f"[i] {msg}", style="dim"))


def success(msg: str) -> None:
    err_console.print(Text(f"[+] {msg}", style="green"))


# --------------------------------------------------------------------------- import / diff


def file_header(plan: ImportPlan) -> None:
    """File-level information, shown once per imported file."""
    announced = "" if plan.announced_count is None else f", header announces {plan.announced_count}"
    console.print(
        t(
            f"{plan.source.name}: format {plan.format}, encoding {plan.encoding}, "
            f"{plan.file_rows} account(s) parsed{announced}",
            "bold",
        )
    )
    for w in plan.file_warnings:
        warn(w)


def render_name_checks(plan: ImportPlan) -> None:
    """Look-alike accounts first: in a pentest they are the most valuable oddity."""
    for group in plan.lookalikes:
        err_console.print(
            Text.assemble(
                ("[!!] LOOK-ALIKE ACCOUNTS:", "bold white on red"),
                " ",
                Text("  ↔  ").join(Text(printable(n), "bold red") for n in group),
                ("  (distinct accounts for SAP, each with its own password)", "red"),
            )
        )
    if plan.name_flags:
        flags = ", ".join(f"{flag}: {n}" for flag, n in sorted(plan.name_flags.items(), key=lambda x: -x[1]))
        warn(f"unusual account names ({flags}) — see 'users --suspicious-names'")
    if plan.anomalies:
        top = sorted(plan.anomalies.items(), key=lambda x: -x[1])
        listed = ", ".join(f"{a}: {n}" for a, n in top[:8]) + (" ..." if len(top) > 8 else "")
        warn(f"field anomalies ({listed}) — see 'users --anomalies'")


def plan_header(plan: ImportPlan) -> None:
    console.rule(
        Text(f"{plan.sid}{'/' + plan.label if plan.label else ''} client {plan.mandt}", style="bold")
    )
    console.print(t(f"{plan.row_count} account(s) in client {plan.mandt}"))
    render_name_checks(plan)
    for w in plan.warnings:
        warn(w)
    for s in plan.same_file_as:
        warn(
            f"this exact file was already imported as {s['sid']}{'/' + s['label'] if s['label'] else ''} "
            f"client {s['mandt']} on {s['imported_at']} (import #{s['id']})"
        )


def _limit(items: list, max_rows: int) -> tuple[list, int]:
    if max_rows and len(items) > max_rows:
        return items[:max_rows], len(items) - max_rows
    return items, 0


def render_diff(diff: Diff, max_rows: int = 25) -> None:
    if diff.previous is None:
        info(f"first snapshot for this system/client: {len(diff.added)} account(s)")
        return
    prev = diff.previous
    info(f"compared with import #{prev['id']} ({prev['source_name']}, {prev['imported_at']})")
    if diff.is_empty:
        success("no difference with the previous snapshot")
        return
    summary = Table(title="Diff summary", show_header=True, header_style="bold")
    summary.add_column("Change")
    summary.add_column("Accounts", justify="right")
    for label, count in diff.counts().items():
        if count:
            summary.add_row(label, str(count))
    console.print(summary)

    def names_table(title: str, names: list[str], style: str) -> None:
        if not names:
            return
        shown, more = _limit(names, max_rows)
        console.print(Text(f"{title}: ", style="bold") + Text(", ").join(t(n, style) for n in shown)
                      + (Text(f" ... (+{more})", style="dim") if more else Text("")))  # fmt: skip

    names_table("Added", diff.added, "green")
    names_table("Removed", diff.removed, "red")
    sections = [
        ("Hash changed (password changed)", diff.hash_changed, ("Account", "Hashes")),
        ("UFLAG changed", diff.uflag, ("Account", "Old", "New")),
        ("Validity changed", diff.validity, ("Account", "Old", "New")),
        ("CODVN changed", diff.codvn, ("Account", "Old", "New")),
        ("Last logon changed", diff.trdat, ("Account", "Old", "New")),
    ]
    for title, rows, cols in sections:
        if not rows:
            continue
        shown, more = _limit(rows, max_rows)
        table = Table(title=title, header_style="bold")
        for c in cols:
            table.add_column(c)
        for row in shown:
            cells = [t(row[0], "bold")]
            for v in row[1:]:
                cells.append(t(", ".join(v) if isinstance(v, list) else v))
            table.add_row(*cells)
        if more:
            table.caption = f"... and {more} more (use --max-rows 0 to show all)"
        console.print(table)


# --------------------------------------------------------------------------- users


def anomalies_cell(u: UserView) -> Text:
    parts = []
    if u.lookalike_of:
        look = "LOOK-ALIKE of " + ", ".join(printable(n) for n in u.lookalike_of)
        parts.append(Text(look, "bold white on red"))
    if u.name_flags:
        parts.append(Text("BNAME: " + ", ".join(u.name_flags), "yellow"))
    if u.anomalies:
        parts.append(Text("; ".join(u.anomalies), "yellow"))
    return Text("; ").join(parts)


def users_table(users: Iterable[UserView], hide_pwd: bool = False, new_since: str | None = None) -> Table:
    table = Table(header_style="bold white on #00205B")
    for col in (
        "SID", "Client", "BNAME", "Anomalies", "Type", "Status", "Password", "Via", "CODVN",
        "Reference hash", "Lock", "Validity", "Last logon", "Reason",
    ):  # fmt: skip
        table.add_column(col, overflow="fold")
    for u in users:
        st = u.status
        ref = u.reference
        via = st.via.value if st.via else ""
        if u.default_password:
            via += " (default)"
        pwd = mask_password(st.password, hide_pwd)
        if st.known_prefix:
            pwd = mask_password(st.known_prefix, hide_pwd) + "…"
        ustyp = u.fields.get("USTYP") or ""
        reasons = list(u.reasons)
        if u.unsafe_salt_reason:
            reasons.append(f"BCODE/PASSCODE not exported ({u.unsafe_salt_reason}) — crack manually")
        status_cell = Text(st.status.value, style=STATUS_STYLE[st.status])
        if new_since and u.cracked_at == new_since:
            status_cell = Text.assemble(
                (st.status.value, STATUS_STYLE[st.status]), ("  NEW", "bold black on bright_green")
            )
        table.add_row(
            t(u.system),
            t(u.mandt),
            t(u.bname, "bold red" if u.lookalike_of else "bold"),
            anomalies_cell(u),
            t(u.state.user_type, TYPE_STYLE.get(ustyp, "")),
            status_cell,
            t(pwd, "bold red" if st.status == Status.CRACKED else "yellow"),
            t(via),
            t(u.fields.get("CODVN") or "-", "magenta" if u.fields.get("CODVN") == "X" else ""),
            t(f"{ref.kind.value} {ref.variant}" if ref else "-"),
            t("locked" if u.state.locked else "unlocked", "red" if u.state.locked else "green"),
            t(u.state.validity, "" if u.state.validity == "valid" else "red"),
            t(u.fields.get("TRDAT") or "-"),
            t("; ".join(reasons), "dim"),
        )
    return table


# --------------------------------------------------------------------------- stats


def render_export(result) -> None:
    if not result.files:
        info("nothing to export (no uncracked hash matched the filters)")
        if result.skipped_cracked:
            info(f"{result.skipped_cracked} hash(es) skipped (already cracked)")
        return
    table = Table(title="Exported hash files", header_style="bold")
    for col in ("File", "Kind", "Variant", "Hashes", "hashcat -m", "john --format"):
        table.add_column(col, justify="right" if col == "Hashes" else "left", overflow="fold")
    for hf in sorted(result.files, key=lambda f: (f.kind.value, f.variant, f.tool.value if f.tool else "")):
        table.add_row(
            t(hf.path.name), hf.kind.value, hf.variant or "-", str(hf.count),
            t(hf.mode.hashcat or "-"), t(hf.mode.john or "-"),
        )  # fmt: skip
    console.print(table)
    info(f"{len(result.files)} file(s) in {result.base_dir}")
    if result.skipped_cracked:
        info(f"{result.skipped_cracked} hash(es) skipped (already cracked)")
    for (kind, variant), n in sorted(result.unsafe.items()):
        warn(f"{n} {kind}/{variant} hash(es) not exported: BNAME unusable as a salt (see .unsafe handling)")
    notes = {hf.mode.note for hf in result.files if hf.mode.note}
    for note in sorted(notes):
        warn(note)
    if result.commands():
        console.print(Text("\nSuggested commands:", style="bold"))
        for cmd in result.commands():
            console.print(t(cmd, "cyan"))


def render_potfile(name: str, result) -> None:
    console.rule(Text(f"potfile {name} ({result.tool})", style="bold"))
    for w in result.warnings:
        warn(w)
    success(
        f"{result.new_cracks} crack(s) stored, {result.matched_hashes} matched a stored hash, "
        f"{len(result.accounts_newly_cracked)} account(s) now cracked"
    )
    details = []
    if result.no_match:
        details.append(f"{result.no_match} hash(es) matched no snapshot (kept)")
    if result.ignored:
        details.append(f"{result.ignored} line(s) ignored (not a SAP hash)")
    if details:
        info(", ".join(details))
    if result.accounts_newly_cracked:
        shown = ", ".join(printable(b) for b in result.accounts_newly_cracked[:20])
        more = (
            f" ... (+{len(result.accounts_newly_cracked) - 20})"
            if len(result.accounts_newly_cracked) > 20
            else ""
        )
        info(f"newly cracked: {shown}{more}")


def render_suim(name: str, result) -> None:
    console.rule(Text(f"SUIM {name}", style="bold"))
    for w in result.warnings:
        warn(w)
    announced = "" if result.announced_count is None else f" (header announced {result.announced_count})"
    if getattr(result, "bname", None):  # "transactions per user" report
        success(
            f"{result.bname}: {result.row_count} transaction(s) stored{announced}, "
            f"user {'matched' if result.matched_accounts else 'NOT'} in the current snapshot "
            f"— {result.sid}/{result.mandt}"
        )
    else:
        success(
            f"{result.tcode}: {result.row_count} user(s) stored{announced}, "
            f"{result.matched_accounts} matched a current account — {result.sid}/{result.mandt}"
        )


def render_params(name: str, result) -> None:
    console.rule(Text(f"params {name}", style="bold"))
    for w in result.warnings:
        warn(w)
    success(f"{result.count} parameter(s) stored for {result.sid}")
    policy = {k: v for k, v in result.params.items() if k.startswith("login/")}
    if policy:
        table = Table(title="login/* policy parameters", header_style="bold")
        table.add_column("Parameter")
        table.add_column("Value")
        for k in sorted(policy):
            table.add_row(t(k), t(policy[k]))
        console.print(table)


def render_stats(stats: list[SystemStats]) -> None:
    for s in stats:
        console.rule(Text(f"{s.sid}{'/' + s.label if s.label else ''} client {s.mandt}", style="bold"))
        info(f"import #{s.import_id}: {s.source_name} ({s.imported_at})")
        overview = Table(show_header=False, box=None)
        overview.add_column(style="bold")
        overview.add_column(justify="right")
        disabled = s.by_status.get(Status.PASSWORD_DISABLED.value, 0)
        for label, value in (
            ("Accounts", s.accounts),
            ("Active (unlocked, valid)", s.active),
            ("Locked", s.locked),
            ("Expired", s.expired),
            ("Not yet valid", s.not_yet_valid),
            ("Password logon disabled (CODVN X)", disabled),
            ("Look-alike accounts", s.lookalikes),
            ("Unusual account names", s.suspicious_names),
            ("Accounts with field anomalies", s.with_anomalies),
        ):
            style = "bold red" if label == "Look-alike accounts" and value else ""
            overview.add_row(Text(label, style), Text(str(value), style))
        console.print(overview)

        side = Table.grid(padding=(0, 4))
        status_t = Table(title="Status", header_style="bold")
        status_t.add_column("Status")
        status_t.add_column("Accounts", justify="right")
        for st in Status:
            if s.by_status.get(st.value):
                status_t.add_row(t(st.value, STATUS_STYLE[st]), str(s.by_status[st.value]))
        codvn_t = Table(title="CODVN", header_style="bold")
        codvn_t.add_column("CODVN")
        codvn_t.add_column("Accounts", justify="right")
        for code, n in sorted(s.by_codvn.items()):
            codvn_t.add_row(code, str(n))
        type_t = Table(title="User type", header_style="bold")
        type_t.add_column("Type")
        type_t.add_column("Accounts", justify="right")
        for label, n in s.by_type.most_common():
            type_t.add_row(label, str(n))
        side.add_row(status_t, codvn_t, type_t)
        console.print(side)

        combo_t = Table(title="Hashes held (combination)", header_style="bold")
        combo_t.add_column("Hashes")
        combo_t.add_column("Accounts", justify="right")
        for label, n in s.by_hash_combo.most_common():
            combo_t.add_row(label, str(n))
        console.print(combo_t)

        if s.anomalies:
            anomalies_t = Table(title="Field anomalies", header_style="bold")
            anomalies_t.add_column("Anomaly")
            anomalies_t.add_column("Accounts", justify="right")
            for label, n in s.anomalies.most_common():
                anomalies_t.add_row(t(label, "yellow"), str(n))
            console.print(anomalies_t)
        hashes_t = Table(title="Hashes", header_style="bold")
        for col in ("Kind", "Variant", "Role", "Total", "Cracked"):
            hashes_t.add_column(col, justify="right" if col in ("Total", "Cracked") else "left")
        for (kind, variant, role), (total, cracked) in sorted(s.hashes.items()):
            hashes_t.add_row(kind, variant, role, str(total), t(cracked, "bold red" if cracked else ""))
        console.print(hashes_t)


# --------------------------------------------------------------------------- findings / summary

SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "info": "dim"}


def findings_table(findings: Iterable) -> Table:
    """Compact table of findings: severity, count, title."""
    tbl = Table(header_style="bold")
    tbl.add_column("Severity")
    tbl.add_column("N", justify="right")
    tbl.add_column("Finding")
    for f in findings:
        tbl.add_row(Text(f.severity, SEVERITY_STYLE.get(f.severity, "")), str(f.count), f.title)
    return tbl


def exploitability_summary(scored: Iterable) -> Text:
    """One-line triage header: exploitable / of which critical / RFC-only / cracked."""
    scored = list(scored)
    expl = sum(1 for s in scored if s.exploitable)
    crit = sum(1 for s in scored if s.exploitable and s.critical)
    rfc = sum(1 for s in scored if s.rfc_only)
    cracked = sum(1 for s in scored if s.user.status.status == Status.CRACKED)
    line = Text()
    line.append("exploitable: ", "bold")
    line.append(str(expl), "bold red" if expl else "bold")
    if crit:
        line.append(f" (critical: {crit})", "bold red")
    line.append(f"  ·  RFC-only: {rfc}  ·  cracked: {cracked}")
    return line
