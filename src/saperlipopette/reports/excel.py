"""Excel report (openpyxl): detail sheets + Summary / CODVN / Critical rights / Findings + charts."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.chart.data_source import AxDataSource, StrRef
from openpyxl.chart.shapes import GraphicalProperties
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from saperlipopette.hashes import STATUSES
from saperlipopette.params import POLICY_PARAMS, policy_weaknesses
from saperlipopette.reportdata import DETAIL_COLUMNS, ReportData

# Clean, modern "IT reporting" palette: slate-indigo base with purposeful accents.
INK = "243B53"  # deep slate-indigo (headers, titles)
HEADER_FILL = PatternFill(start_color=INK, end_color=INK, fill_type="solid")
HEADER_FONT = Font(bold=True, color="FFFFFF")
ZEBRA_FILL = PatternFill(start_color="F0F4F8", end_color="F0F4F8", fill_type="solid")
CENTER = Alignment(horizontal="center", vertical="center")
LEFT = Alignment(horizontal="left", vertical="center")
TITLE_FONT = Font(bold=True, size=14, color=INK)

# Bar series (Accounts, Active, Cracked, Exploitable, ...): neutral -> alert progression.
PALETTE = ["486581", "4098D7", "E0A458", "D1495B", "3EB489", "829AB1", "7C6BA8", "2CB1BF"]
# Status palette, semantic: red (cracked) -> amber (partial) -> blue (to do) -> greys (inert).
STATUS_COLOR = {
    "cracked": "D1495B", "partial": "E0A458", "to_crack": "4098D7",
    "password_disabled": "829AB1", "no hash": "CBD5E0",
}  # fmt: skip
# Detail columns: left-align free text, center compact/coded columns (1-based indices).
_LEFT_COLS = frozenset({3, 8, 10, 11, 15})  # BNAME, Password, Reference hash, Critical tcodes, Reason

# openpyxl rejects these control characters in cell text.
_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean(value: object) -> object:
    if isinstance(value, str) and _ILLEGAL.search(value):
        return _ILLEGAL.sub(lambda m: f"\\x{ord(m.group()):02x}", value)
    return value


def _style_header(ws: Worksheet, row: int, ncols: int) -> None:
    _style_header_cells(ws, row, range(1, ncols + 1))


def _style_header_cells(ws: Worksheet, row: int, cols) -> None:
    for c in cols:
        cell = ws.cell(row=row, column=c)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = CENTER


def _vcenter(ws: Worksheet) -> None:
    """Center every populated cell vertically, keeping its horizontal alignment."""
    for row in ws.iter_rows():
        for cell in row:
            if cell.value is not None:
                a = cell.alignment
                cell.alignment = Alignment(horizontal=a.horizontal, vertical="center", wrap_text=a.wrap_text)


def _autofit(ws: Worksheet, widths: dict[int, int]) -> None:
    for col, width in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = width


def _safe_title(name: str, used: set[str]) -> str:
    title = re.sub(r"[\[\]:*?/\\]", "-", name)[:31] or "Sheet"
    base, i = title, 1
    while title in used:
        suffix = f"-{i}"
        title = base[: 31 - len(suffix)] + suffix
        i += 1
    used.add(title)
    return title


def _detail_sheet(wb: Workbook, data: ReportData, sid: str, mandt: str, used: set[str]) -> None:
    ws = wb.create_sheet(_safe_title(f"{sid}-{mandt}", used))
    ws.append(DETAIL_COLUMNS)
    _style_header(ws, 1, len(DETAIL_COLUMNS))
    for r, row in enumerate(data.rows_for(sid, mandt), start=2):
        ws.append([_clean(v) for v in row])
        for c in range(1, len(DETAIL_COLUMNS) + 1):
            cell = ws.cell(row=r, column=c)
            cell.alignment = LEFT if c in _LEFT_COLS else CENTER
            if r % 2 == 0:
                cell.fill = ZEBRA_FILL
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(DETAIL_COLUMNS))}1"
    _autofit(ws, {1: 6, 2: 7, 3: 20, 4: 13, 5: 10, 6: 8, 7: 11, 8: 18, 9: 7, 10: 22, 11: 24, 15: 40})


def _set_text_categories(chart, ref: str) -> None:
    """Point a chart's category axis at TEXT cells via a strRef (Numbers crashes on numRef->text)."""
    src = AxDataSource(strRef=StrRef(f=ref))
    for ser in chart.series:
        ser.cat = src


def _summary_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("Summary", 0)
    ws["A1"] = "Saperlipopette — USR02 analysis"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"Generated {data.generated_at}"
    ws["A2"].font = Font(italic=True, color="808080")
    header_row = 4
    cols = ["System", "Client", "Accounts", "Active", "Cracked", "Exploitable", "BCODE", "PASSCODE",
            "x-issha-1024", "x-issha512-15000", "CODVN X"]  # fmt: skip
    ws.append([]) if ws.max_row < header_row - 1 else None
    for c, name in enumerate(cols, start=1):
        ws.cell(row=header_row, column=c, value=name)
    _style_header(ws, header_row, len(cols))
    exploitable_by = {}
    for s in data.scored:
        key = (s.user.sid, s.user.mandt)
        exploitable_by[key] = exploitable_by.get(key, 0) + (1 if s.exploitable else 0)
    row = header_row + 1
    for st in data.stats:

        def hcount(variant_role_prefix: str, st=st) -> int:
            return sum(
                tot
                for (k, v, _r), (tot, _c) in st.hashes.items()
                if f"{k}:{v}".startswith(variant_role_prefix)
            )

        ws.cell(row=row, column=1, value=f"{st.sid}{('/' + st.label) if st.label else ''}")
        ws.cell(row=row, column=2, value=st.mandt)
        ws.cell(row=row, column=3, value=st.accounts)
        ws.cell(row=row, column=4, value=st.active)
        ws.cell(row=row, column=5, value=st.by_status.get("cracked", 0))
        ws.cell(row=row, column=6, value=exploitable_by.get((st.sid, st.mandt), 0))
        ws.cell(row=row, column=7, value=hcount("bcode:"))
        ws.cell(row=row, column=8, value=hcount("passcode:"))
        ws.cell(row=row, column=9, value=hcount("pwdsaltedhash:x-issha-1024"))
        ws.cell(row=row, column=10, value=hcount("pwdsaltedhash:x-issha512-15000"))
        ws.cell(row=row, column=11, value=st.by_status.get("password_disabled", 0))
        # Helper column (M, hidden): unique "SID/client" label for the bar chart categories.
        ws.cell(row=row, column=13, value=f"{st.sid}/{st.mandt}")
        row += 1
    last = row - 1
    _autofit(ws, {1: 16, 2: 8, 3: 10, 4: 8, 5: 9, 6: 12, 7: 8, 8: 10, 9: 14, 10: 18, 11: 10})
    ws.column_dimensions["M"].hidden = True

    # Per-system status matrix (hidden helper, cols N.. onward) feeding the stacked status chart.
    statuses_present = [s for s in STATUSES if sum(st.by_status.get(s, 0) for st in data.stats) > 0]
    mcol0 = 14
    for j, stv in enumerate(statuses_present):
        ws.cell(row=header_row, column=mcol0 + j, value=stv)
    mr = header_row + 1
    for st in data.stats:
        for j, stv in enumerate(statuses_present):
            ws.cell(row=mr, column=mcol0 + j, value=st.by_status.get(stv, 0))
        mr += 1
    for j in range(len(statuses_present)):
        ws.column_dimensions[get_column_letter(mcol0 + j)].hidden = True

    # Charts below the tables (same height + anchor row => tops and bottoms line up).
    chart_row = last + 3
    chart_h = 11  # cm
    if last >= header_row + 1:
        bar = BarChart()
        bar.title = "Accounts vs cracked vs exploitable"
        bar.type = "col"
        bar.gapWidth = 60
        cat_ref = f"'Summary'!${get_column_letter(13)}${header_row + 1}:${get_column_letter(13)}${last}"
        data_ref = Reference(ws, min_col=3, max_col=6, min_row=header_row, max_row=last)
        bar.add_data(data_ref, titles_from_data=True)
        _set_text_categories(bar, cat_ref)
        for i, serie in enumerate(bar.series):
            serie.graphicalProperties = GraphicalProperties(solidFill=PALETTE[i % len(PALETTE)])
        bar.height, bar.width = chart_h, 17
        ws.add_chart(bar, f"A{chart_row}")

        stacked = BarChart()
        stacked.title = "Accounts by status, per system"
        stacked.type = "col"
        stacked.grouping = "stacked"
        stacked.overlap = 100
        stacked.gapWidth = 60
        sdata = Reference(
            ws, min_col=mcol0, max_col=mcol0 + len(statuses_present) - 1, min_row=header_row, max_row=last
        )
        stacked.add_data(sdata, titles_from_data=True)
        _set_text_categories(stacked, cat_ref)
        for i, serie in enumerate(stacked.series):
            serie.graphicalProperties = GraphicalProperties(
                solidFill=STATUS_COLOR.get(statuses_present[i], "6C6C6C")
            )
        stacked.height, stacked.width = chart_h, 17
        ws.add_chart(stacked, f"J{chart_row}")


def _codvn_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("CODVN")
    codvns = sorted({c for st in data.stats for c in st.by_codvn})
    header = ["System", "Client", *codvns]
    ws.append(header)
    _style_header(ws, 1, len(header))
    for st in data.stats:
        ws.append([f"{st.sid}{('/' + st.label) if st.label else ''}", st.mandt,
                   *[st.by_codvn.get(c, 0) for c in codvns]])  # fmt: skip

    # Accounts by the exact combination of password hashes they hold (any combination, not only the
    # CODVN-canonical ones) — a BCODE+PWDSALTEDHASH account or a PWDSALTEDHASH-only account show here.
    combos = sorted({c for st in data.stats for c in st.by_hash_combo})
    if combos:
        ws.append([])
        title_row = ws.max_row + 1
        ws.cell(row=title_row, column=1, value="Accounts by hash combination").font = TITLE_FONT
        head_row = title_row + 1
        combo_header = ["System", "Client", *combos]
        for col, val in enumerate(combo_header, start=1):
            ws.cell(row=head_row, column=col, value=val)
        _style_header_cells(ws, head_row, range(1, len(combo_header) + 1))
        for st in data.stats:
            ws.append(
                [
                    f"{st.sid}{('/' + st.label) if st.label else ''}",
                    st.mandt,
                    *[st.by_hash_combo.get(c, 0) for c in combos],
                ]
            )
    _autofit(ws, {1: 16, 2: 8})
    _vcenter(ws)


def _critical_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("Critical rights")
    compromised = [s for s in data.scored if s.exploitable and s.critical]
    tcodes = sorted({tc for s in compromised for tc in s.critical})
    header = ["SID", "Client", "BNAME", "Score", *tcodes]
    ws.append(header)
    _style_header(ws, 1, len(header))
    for s in compromised:
        row = [s.user.sid, s.user.mandt, _clean(s.user.bname), s.score]
        row += ["X" if tc in s.critical else "" for tc in tcodes]
        ws.append(row)
        for c in range(5, len(header) + 1):
            ws.cell(row=ws.max_row, column=c).alignment = CENTER
    if not compromised:
        ws.append(["(no compromised account with critical transactions)"])
    _autofit(ws, {1: 6, 2: 7, 3: 20, 4: 8})


def _findings_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("Findings")
    ws.append(["Severity", "Finding", "Count", "OWASP", "Details"])
    _style_header(ws, 1, 5)
    sev_fill = {
        "critical": PatternFill("solid", fgColor="C1292E"),
        "high": PatternFill("solid", fgColor="E0A458"),
        "medium": PatternFill("solid", fgColor="F2C14E"),
        "info": PatternFill("solid", fgColor="D6DEE7"),
    }
    for f in data.findings:
        shown = f.items[:50]
        extra = f" | (+{f.count - 50} more - see HTML report)" if f.count > 50 else ""
        ws.append([f.severity, f.title, f.count, f.owasp, _clean(" | ".join(shown)) + extra])
        if f.owasp_url:
            link = ws.cell(row=ws.max_row, column=4)
            link.hyperlink = f.owasp_url
            link.font = Font(color="0563C1", underline="single")
        cell = ws.cell(row=ws.max_row, column=1)
        if f.severity in sev_fill:
            cell.fill = sev_fill[f.severity]
            cell.font = Font(bold=True, color="FFFFFF" if f.severity == "critical" else "000000")
        ws.cell(row=ws.max_row, column=4).alignment = Alignment(wrap_text=False)
    _autofit(ws, {1: 10, 2: 48, 3: 7, 4: 120})


def _policy_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("Policy")
    ws["A1"] = "Password policy"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = "Profile parameters are set per instance (SID), not per client."
    ws["A2"].font = Font(italic=True, color="808080")
    weak_fill = PatternFill("solid", fgColor="D1495B")
    ok_fill = PatternFill("solid", fgColor="3EB489")
    row = 4
    for sid, pol in sorted(data.policies.items()):
        ws.cell(row=row, column=1, value=f"{sid} - instance parameters").font = Font(bold=True, color=INK)
        row += 1
        for c, name in enumerate(("Parameter", "Value", "Assessment"), start=1):
            ws.cell(row=row, column=c, value=name)
        _style_header(ws, row, 3)
        row += 1
        weak = dict(policy_weaknesses(pol))
        for name in POLICY_PARAMS:
            if name in pol:
                ws.cell(row=row, column=1, value=name)
                ws.cell(row=row, column=2, value=pol[name])
                note = weak.get(name)
                cell = ws.cell(row=row, column=3, value=(f"WEAK - {note}") if note else "ok")
                cell.fill = weak_fill if note else ok_fill
                cell.font = Font(color="FFFFFF", bold=bool(note))
                row += 1
        row += 1
    if not data.policies:
        ws.cell(row=row, column=1, value=(
            "No password-policy parameters imported. Run RSPARAM/RSPFPAR in SA38 (or read RZ11), "
            "then: saperlipopette import params <file> --sid SID."
        ))
        row += 2
    secpol: dict[str, int] = {}
    for sc in data.scored:
        sp = (sc.user.fields.get("SECURITY_POLICY") or "").strip()
        if sp:
            secpol[sp] = secpol.get(sp, 0) + 1
    sp_cell = ws.cell(row=row, column=1, value="Per-user security policies (USR02.SECURITY_POLICY)")
    sp_cell.font = Font(bold=True, color=INK)
    row += 1
    if secpol:
        for c, name in enumerate(("Policy", "Accounts"), start=1):
            ws.cell(row=row, column=c, value=name)
        _style_header(ws, row, 2)
        row += 1
        for name, cnt in sorted(secpol.items(), key=lambda kv: -kv[1]):
            ws.cell(row=row, column=1, value=name)
            ws.cell(row=row, column=2, value=cnt)
            row += 1
        ws.cell(
            row=row + 1, column=1,
            value="Detail of each policy: transaction SECPOL (tables SECPOL / SECPOLATTR).",
        )
    else:
        ws.cell(row=row, column=1, value="No account carries an individual SECURITY_POLICY.")
    _autofit(ws, {1: 44, 2: 16, 3: 62})


def _passwords_sheet(wb: Workbook, data: ReportData) -> None:
    ws = wb.create_sheet("Passwords")
    ws["A1"] = "Password reuse & most common passwords"
    ws["A1"].font = TITLE_FONT
    cracked = [
        sc for sc in data.scored
        if sc.user.status.status.value == "cracked" and sc.user.status.password
    ]
    if not cracked:
        ws["A3"] = "No cracked password yet."
        return
    counts = Counter(sc.user.status.password for sc in cracked)
    by_pw: dict[str, list[str]] = {}
    for sc in cracked:
        by_pw.setdefault(sc.user.status.password, []).append(f"{sc.user.sid}/{sc.user.mandt} {sc.user.bname}")
    reused = sum(c for c in counts.values() if c >= 2)
    ws["A3"] = (
        f"{len(cracked)} cracked account(s), {len(counts)} distinct password(s); "
        f"{reused} share a password with at least one other. See the 'Passwords reused between "
        f"accounts' finding (Findings sheet)."
    )
    row = 5
    for c, name in enumerate(("#", "Password", "Accounts", "Logins"), start=1):
        ws.cell(row=row, column=c, value=name)
    _style_header(ws, row, 4)
    row += 1
    shared_fill = PatternFill("solid", fgColor="FDE7E9")
    for rank, (pw, cnt) in enumerate(counts.most_common(50), 1):
        ws.cell(row=row, column=1, value=rank)
        ws.cell(row=row, column=2, value=(chr(0x2022) * len(pw)) if data.hide_pwd else pw)
        ws.cell(row=row, column=3, value=cnt)
        ws.cell(row=row, column=4, value=" | ".join(by_pw.get(pw, [])))
        if cnt >= 2:
            for col in range(1, 5):
                ws.cell(row=row, column=col).fill = shared_fill
        row += 1
    _autofit(ws, {1: 6, 2: 28, 3: 10, 4: 70})


def build_excel(data: ReportData, output: str | Path) -> Path:
    wb = Workbook()
    wb.remove(wb.active)  # drop the default sheet
    _summary_sheet(wb, data)
    _codvn_sheet(wb, data)
    _policy_sheet(wb, data)
    _passwords_sheet(wb, data)
    _critical_sheet(wb, data)
    _findings_sheet(wb, data)
    for name in ("Summary", "CODVN", "Policy", "Passwords", "Critical rights", "Findings"):
        _vcenter(wb[name])
    used: set[str] = {"Summary", "CODVN", "Policy", "Passwords", "Critical rights", "Findings"}
    for sid, mandt in data.systems:
        _detail_sheet(wb, data, sid, mandt, used)
    path = Path(output)
    wb.save(path)
    return path
