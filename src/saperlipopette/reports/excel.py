"""Excel annex: one sheet per SID/client listing the accounts (coloured), nothing else.

Mirrors the HTML Accounts tables: SID, Client, BNAME, Type, Status (cracked / not cracked / disabled),
CODVN, Reference hash, Lock, Validity, Last logon, Reason. Type / Status / Lock / Validity are colour
coded. The sheet title carries the snapshot's import datetime.

Status here is deliberately binary (compromised: yes/no): the HTML report's "partial" status
folds into "not cracked", because the annex answers one question per account, not the nuance of
how a hash was proven. See docs/reports.md.
"""

from __future__ import annotations

import re
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from saperlipopette import i18n
from saperlipopette.reportdata import ReportData

INK = "243B53"
FONT = "Avenir Next"
HEADER_FILL = PatternFill("solid", fgColor=INK)
HEADER_FONT = Font(bold=True, color="FFFFFF", name=FONT)
CENTER = Alignment(horizontal="center", vertical="center")
LEFT = Alignment(horizontal="left", vertical="center")
TITLE_FONT = Font(bold=True, size=13, color=INK, name=FONT)
BASE = Font(name=FONT)
WHITE = Font(color="FFFFFF", name=FONT)
DARK = Font(color="1B2733", name=FONT)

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
    lang = i18n.norm_lang(data.lang)
    ws = wb.create_sheet(_safe_title(f"{sid}-{mandt}", used))
    st = next((s for s in data.stats if s.sid == sid and s.mandt == mandt), None)
    has_imp = st and getattr(st, "imported_at", None)
    when = f"  ·  {i18n.xl(lang, 'imported')} {st.imported_at}" if has_imp else ""
    since10 = (data.since or "")[:10]
    extra = f"  ·  {i18n.xl(lang, 'new_since')} {since10}" if since10 else ""
    ws["A1"] = f"{sid} / {i18n.xl(lang, 'client')} {mandt}{when}{extra}"
    ws["A1"].font = TITLE_FONT
    cols = _COLS + (["New"] if since10 else [])
    ncols = len(cols)
    header_row = 3
    for c, name in enumerate(cols, start=1):
        ws.cell(row=header_row, column=c, value=i18n.col_label(lang, name))
    _style_header(ws, header_row, ncols)

    r = header_row + 1
    for src in data.rows_for(sid, mandt):
        eng = [src[i] for i in _SRC]
        eng[4] = _simple_status(src[4])  # cracked / not cracked / disabled (english, for colour lookup)
        is_new = bool(since10) and bool(src[15]) and src[15] >= since10
        disp = list(eng)
        disp[4] = i18n.value_label(lang, eng[4])
        disp[7] = i18n.value_label(lang, eng[7])
        disp[8] = i18n.value_label(lang, eng[8])
        if since10:
            eng.append("NEW" if is_new else "")
            disp.append(i18n.t(lang, "accounts.new") if is_new else "")
        for c, v in enumerate(disp, start=1):
            cell = ws.cell(row=r, column=c, value=_clean(v))
            cell.font = BASE
            cell.alignment = LEFT if c in _LEFT_COLS else CENTER
        if eng[3] in TYPE_FILL:
            _paint(ws.cell(row=r, column=4), TYPE_FILL[eng[3]], WHITE)
        if eng[4] in STATUS_FILL:
            _paint(ws.cell(row=r, column=5), STATUS_FILL[eng[4]], WHITE)
        if eng[7] in LOCK_FILL:
            _paint(ws.cell(row=r, column=8), LOCK_FILL[eng[7]], WHITE)
        if eng[8] in VALID_FILL:
            vfont = DARK if eng[8] == "not yet valid" else WHITE
            _paint(ws.cell(row=r, column=9), VALID_FILL[eng[8]], vfont)
        if since10 and is_new:
            _paint(ws.cell(row=r, column=ncols), "6C5CE7", WHITE)
        r += 1

    ws.freeze_panes = f"A{header_row + 1}"
    ws.auto_filter.ref = f"A{header_row}:{get_column_letter(ncols)}{header_row}"
    widths = {1: 6, 2: 7, 3: 22, 4: 14, 5: 13, 6: 7, 7: 20, 8: 12, 9: 16, 10: 12, 11: 44}
    if since10:
        widths[ncols] = 9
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
