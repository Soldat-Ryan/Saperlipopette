"""Standalone offline HTML report: inline CSS, SVG charts built in Python, no CDN, no JS required."""

from __future__ import annotations

import html
import math
from pathlib import Path

from saperlipopette.hashes import STATUSES
from saperlipopette.reportdata import DETAIL_COLUMNS, ReportData
from saperlipopette.textio import printable

PALETTE = ["#486581", "#4098d7", "#e0a458", "#d1495b", "#3eb489", "#829ab1", "#7c6ba8", "#2cb1bf"]
SEV_COLOR = {"critical": "#d1495b", "high": "#e0a458", "medium": "#f2c14e", "info": "#4098d7"}
# Status pie, same semantic mapping as the Excel report.
STATUS_COLOR = {
    "cracked": "#d1495b", "partial": "#e0a458", "to_crack": "#4098d7",
    "password_disabled": "#829ab1", "no hash": "#cbd5e0",
}  # fmt: skip


def _esc(value: object) -> str:
    return html.escape(printable("" if value is None else str(value)))


def _svg_bars(series: list[tuple[str, int]], width: int = 560, height: int = 240) -> str:
    if not series:
        return "<p class='muted'>No data.</p>"
    maxv = max(v for _, v in series) or 1
    pad, gap = 40, 8
    bw = max(12, (width - 2 * pad - gap * (len(series) - 1)) / len(series))
    bars = []
    for i, (label, v) in enumerate(series):
        x = pad + i * (bw + gap)
        bh = (height - 2 * pad) * v / maxv
        y = height - pad - bh
        color = PALETTE[i % len(PALETTE)]
        bars.append(
            f"<rect x='{x:.1f}' y='{y:.1f}' width='{bw:.1f}' height='{bh:.1f}' fill='{color}'><title>{_esc(label)}: {v}</title></rect>"
        )
        bars.append(
            f"<text x='{x + bw / 2:.1f}' y='{height - pad + 14}' font-size='10' text-anchor='middle'>{_esc(label[:10])}</text>"
        )
        bars.append(
            f"<text x='{x + bw / 2:.1f}' y='{y - 4:.1f}' font-size='10' text-anchor='middle' fill='#333'>{v}</text>"
        )
    return (
        f"<svg viewBox='0 0 {width} {height}' width='100%' role='img' style='max-width:{width}px'>"
        f"<line x1='{pad}' y1='{height - pad}' x2='{width - pad}' y2='{height - pad}' stroke='#ccc'/>"
        + "".join(bars)
        + "</svg>"
    )


def _svg_pie(
    series: list[tuple[str, int]], size: int = 220, colors: list[str] | None = None
) -> str:
    total = sum(v for _, v in series)
    if not total:
        return "<p class='muted'>No data.</p>"
    cx = cy = size / 2
    r = size / 2 - 4
    angle = -math.pi / 2
    slices, legend = [], []
    for i, (label, v) in enumerate(series):
        frac = v / total
        a2 = angle + frac * 2 * math.pi
        large = 1 if frac > 0.5 else 0
        x1, y1 = cx + r * math.cos(angle), cy + r * math.sin(angle)
        x2, y2 = cx + r * math.cos(a2), cy + r * math.sin(a2)
        color = colors[i] if colors else PALETTE[i % len(PALETTE)]
        if frac >= 0.999:
            slices.append(
                f"<circle cx='{cx}' cy='{cy}' r='{r}' fill='{color}'><title>{_esc(label)}: {v}</title></circle>"
            )
        else:
            slices.append(
                f"<path d='M{cx},{cy} L{x1:.2f},{y1:.2f} A{r},{r} 0 {large},1 {x2:.2f},{y2:.2f} Z' fill='{color}'>"
                f"<title>{_esc(label)}: {v}</title></path>"
            )
        legend.append(
            f"<div><span class='sw' style='background:{color}'></span>{_esc(label)} — {v} ({frac * 100:.0f}%)</div>"
        )
        angle = a2
    return (
        f"<div class='pie'><svg viewBox='0 0 {size} {size}' width='{size}' height='{size}' role='img'>{''.join(slices)}</svg>"
        f"<div class='legend'>{''.join(legend)}</div></div>"
    )


CSS = """
:root{--navy:#243b53;--grey:#627d98}
*{box-sizing:border-box}body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1b2733;background:#f4f7fa}
header{background:var(--navy);color:#fff;padding:20px 28px}header h1{margin:0;font-size:20px}header .meta{opacity:.8;font-size:13px;margin-top:4px}
main{max-width:1200px;margin:0 auto;padding:20px 28px}
h2{color:var(--navy);border-bottom:2px solid #dbe4ee;padding-bottom:6px;margin-top:36px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:12px 0;background:#fff}
th{background:var(--navy);color:#fff;text-align:left;padding:6px 8px;position:sticky;top:0}
td{padding:5px 8px;border-bottom:1px solid #eee;white-space:nowrap}
tr:nth-child(even) td{background:#f0f4f8}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:14px 0}
.card{background:#fff;border:1px solid #dbe4ee;border-radius:8px;padding:14px 18px;min-width:150px}
.card .n{font-size:26px;font-weight:700;color:var(--navy)}.card .l{color:var(--grey);font-size:12px}
.charts{display:flex;gap:30px;flex-wrap:wrap;align-items:flex-start}
.pie{display:flex;gap:14px;align-items:center}.legend{font-size:12px}.legend div{margin:2px 0}
.sw{display:inline-block;width:11px;height:11px;border-radius:2px;margin-right:6px;vertical-align:middle}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:700}
.muted{color:var(--grey)}.scroll{overflow:auto;max-height:520px;border:1px solid #dbe4ee;border-radius:6px}
details{background:#fff;border:1px solid #dbe4ee;border-radius:6px;margin:8px 0;padding:4px 10px}
summary{cursor:pointer;font-weight:600;padding:6px 0}
.pill{background:#eef2f7;border-radius:4px;padding:0 5px;font-size:11px;color:var(--navy)}
"""


def _detail_table(data: ReportData, sid: str, mandt: str) -> str:
    rows = data.rows_for(sid, mandt)
    head = "".join(f"<th>{_esc(c)}</th>" for c in DETAIL_COLUMNS)
    body = "".join("<tr>" + "".join(f"<td>{_esc(v)}</td>" for v in row) + "</tr>" for row in rows)
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def build_html(data: ReportData, output: str | Path) -> Path:
    status_totals: dict[str, int] = {s: 0 for s in STATUSES}
    for st in data.stats:
        for k, v in st.by_status.items():
            status_totals[k] = status_totals.get(k, 0) + v
    status_series = [(k, v) for k, v in status_totals.items() if v]
    sys_series = [(f"{st.sid}/{st.mandt}", st.accounts) for st in data.stats]

    cards = "".join(
        f"<div class='card'><div class='n'>{n}</div><div class='l'>{_esc(label)}</div></div>"
        for label, n in [
            ("Accounts", data.total_accounts),
            ("Cracked", data.total_cracked),
            ("Exploitable", data.total_exploitable),
            ("Compromised + critical", sum(1 for s in data.scored if s.exploitable and s.critical)),
            ("Findings", len(data.findings)),
        ]
    )

    findings_html = []
    for f in data.findings:
        color = SEV_COLOR.get(f.severity, "#2a6fb0")
        items = "".join(f"<li>{_esc(it)}</li>" for it in f.items)
        more = f"<p class='muted'>… showing {len(f.items)} of {f.count}</p>" if f.count > len(f.items) else ""
        note = f"<p class='muted'>{_esc(f.note)}</p>" if f.note else ""
        findings_html.append(
            f"<details open><summary><span class='sev' style='background:{color}'>{_esc(f.severity)}</span> "
            f"{_esc(f.title)} <span class='pill'>{f.count}</span></summary>{note}<ul>{items}</ul>{more}</details>"
        )

    combo_totals: dict[str, int] = {}
    for st in data.stats:
        for k, v in st.by_hash_combo.items():
            combo_totals[k] = combo_totals.get(k, 0) + v
    combo_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>"
        for k, v in sorted(combo_totals.items(), key=lambda kv: -kv[1])
    )
    combo_html = (
        f"<section><h2>Password hashes held</h2><table class='mini'><thead><tr><th>Combination</th>"
        f"<th>Accounts</th></tr></thead><tbody>{combo_rows}</tbody></table></section>"
        if combo_rows
        else ""
    )

    detail_sections = "".join(
        f"<details><summary>{_esc(sid)} / client {_esc(mandt)} — {len(data.rows_for(sid, mandt))} accounts</summary>"
        f"{_detail_table(data, sid, mandt)}</details>"
        for sid, mandt in data.systems
    )

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Saperlipopette report</title><style>{CSS}</style></head><body>
<header><h1>Saperlipopette — SAP USR02 analysis</h1><div class="meta">Generated {_esc(data.generated_at)} · offline report</div></header>
<main>
<section><div class="cards">{cards}</div></section>
<section><h2>Overview</h2><div class="charts">
<div><h3 class="muted">Accounts by system</h3>{_svg_bars(sys_series)}</div>
<div><h3 class="muted">Accounts by status</h3>{_svg_pie(status_series, colors=[STATUS_COLOR.get(k, "#6c6c6c") for k, _ in status_series])}</div>
</div></section>
{combo_html}
<section><h2>Findings</h2>{"".join(findings_html) or "<p class='muted'>No finding.</p>"}</section>
<section><h2>Accounts</h2>{detail_sections}</section>
</main></body></html>"""
    path = Path(output)
    path.write_text(doc, encoding="utf-8")
    return path
