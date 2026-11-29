"""Excel annex: one sheet per SID/client listing the accounts (coloured), nothing else.

Mirrors the HTML Accounts tables: SID, Client, BNAME, Type, Status (cracked / not cracked / disabled),
CODVN, Reference hash, Lock, Validity, Last logon, Reason. Type / Status / Lock / Validity are colour
coded. The sheet title carries the snapshot's import datetime.
"""

from __future__ import annotations

import re
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from saperlipopette.reportdata import ReportData

INK = "243B53"
HEADER_FILL = PatternFill("solid", fgColor=INK)
HEADER_FONT = Font(bold=True, color="FFFFFF")
ZEBRA_FILL = PatternFill("solid", fgColor="F0F4F8")
CENTER = Alignment(horizontal="center", vertical="center")
LEFT = Alignment(horizontal="left", vertical="center")
TITLE_FONT = Font(bold=True, size=13, color=INK)
WHITE = Font(color="FFFFFF", bold=True)
DARK = Font(color="1B2733", bold=True)

# Colour keys mirror the HTML report.
TYPE_FILL = {
    "Dialog": "4098D7", "System": "7C6BA8", "Communication": "2CB1BF",
    "Service": "E0A458", "Reference": "829AB1",
}  # fmt: skip
STATUS_FILL = {"cracked": "D1495B", "not cracked": "4098D7", "disabled": "829AB1"}
LOCK_FILL = {"locked": "829AB1", "unlocked": "E0A458"}
VALID_FILL = {"valid": "3EB489", "expired": "829AB1", "not yet valid": "B0B8C4"}

# Annex columns, with their source index in ReportData.rows_for().
_COLS = ["SID", "Client", "BNAME", "Type", "Status", "CODVN", "Reference hash",
         "Lock", "Validity", "Last logon", "Reason"]  # fmt: skip
_SRC = [0, 1, 2, 3, 4, 8, 9, 11, 12, 13, 14]
_LEFT_COLS = {3, 7, 11}  # BNAME, Reference hash, Reason (1-based)

_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean(value: object) -> object:
    if isinstance(value, str) and _ILLEGAL.search(value):
        return _ILLEGAL.sub(lambda m: f"\\x{ord(m.group()):02x}", value)
    return value


def _safe_title(name: str, used: set[str]) -> str:
    title = re.sub(r"[\[\]:*?/\\]", "-", name)[:31] or "Sheet"
    base, i = title, 1
    while title in used:
        suffix = f"-{i}"
        title = base[: 31 - len(suffix)] + suffix
        i += 1
    used.add(title)
    return title


def _style_header(ws: Worksheet, row: int, ncols: int) -> None:
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = CENTER


def _autofit(ws: Worksheet, widths: dict[int, int]) -> None:
    for col, width in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = width


def _vcenter(ws: Worksheet) -> None:
    for row in ws.iter_rows():
        for cell in row:
            if cell.value is not None:
                a = cell.alignment
                cell.alignment = Alignment(horizontal=a.horizontal, vertical="center", wrap_text=a.wrap_text)


def _simple_status(value: str) -> str:
    if value == "cracked":
        return "cracked"
    if value == "password_disabled":
        return "disabled"
    return "not cracked"


def _paint(cell, color: str, font: Font) -> None:
    cell.fill = PatternFill("solid", fgColor=color)
    cell.font = font


def _annex_sheet(wb: Workbook, data: ReportData, sid: str, mandt: str, used: set[str]) -> None:
    ws = wb.create_sheet(_safe_title(f"{sid}-{mandt}", used))
    st = next((s for s in data.stats if s.sid == sid and s.mandt == mandt), None)
    when = f"  ·  imported {st.imported_at}" if st and getattr(st, "imported_at", None) else ""
    since10 = (data.since or "")[:10]
    extra = f"  ·  new since {since10}" if since10 else ""
    ws["A1"] = f"{sid} / client {mandt}{when}{extra}"
    ws["A1"].font = TITLE_FONT
    cols = _COLS + (["New"] if since10 else [])
    ncols = len(cols)
    header_row = 3
    for c, name in enumerate(cols, start=1):
        ws.cell(row=header_row, column=c, value=name)
    _style_header(ws, header_row, ncols)

    r = header_row + 1
    for src in data.rows_for(sid, mandt):
        vals = [src[i] for i in _SRC]
        vals[4] = _simple_status(src[4])  # Status -> cracked / not cracked / disabled
        is_new = bool(since10) and bool(src[15]) and src[15] >= since10
        if since10:
            vals = vals + ["NEW" if is_new else ""]
        for c, v in enumerate(vals, start=1):
            cell = ws.cell(row=r, column=c, value=_clean(v))
            cell.alignment = LEFT if c in _LEFT_COLS else CENTER
            if (r - header_row) % 2 == 0:
                cell.fill = ZEBRA_FILL
        if vals[3] in TYPE_FILL:
            _paint(ws.cell(row=r, column=4), TYPE_FILL[vals[3]], WHITE)
        if vals[4] in STATUS_FILL:
            _paint(ws.cell(row=r, column=5), STATUS_FILL[vals[4]], WHITE)
        if vals[7] in LOCK_FILL:
            _paint(ws.cell(row=r, column=8), LOCK_FILL[vals[7]], WHITE)
        if vals[8] in VALID_FILL:
            vfont = DARK if vals[8] == "not yet valid" else WHITE
            _paint(ws.cell(row=r, column=9), VALID_FILL[vals[8]], vfont)
        if since10 and is_new:
            _paint(ws.cell(row=r, column=ncols), "D1495B", WHITE)
        r += 1

    ws.freeze_panes = f"A{header_row + 1}"
    ws.auto_filter.ref = f"A{header_row}:{get_column_letter(ncols)}{header_row}"
    widths = {1: 6, 2: 7, 3: 22, 4: 14, 5: 13, 6: 7, 7: 20, 8: 11, 9: 14, 10: 12, 11: 44}
    if since10:
        widths[ncols] = 8
    _autofit(ws, widths)
    _vcenter(ws)


def build_excel(data: ReportData, output: str | Path) -> Path:
    wb = Workbook()
    wb.remove(wb.active)  # drop the default sheet
    used: set[str] = set()
    for sid, mandt in data.systems:
        _annex_sheet(wb, data, sid, mandt, used)
    if not wb.sheetnames:
        wb.create_sheet("Accounts")["A1"] = "No account."
    path = Path(output)
    wb.save(path)
    return path
