"""Standalone offline HTML report: inline CSS, SVG charts built in Python, no CDN. A little JS is
used only for click-to-copy (the report renders and reads fine without it)."""

from __future__ import annotations

import html
import json
import math
import re
from collections import Counter
from pathlib import Path

from saperlipopette import i18n
from saperlipopette.hashes import STATUSES
from saperlipopette.params import POLICY_PARAMS, policy_weaknesses
from saperlipopette.reportdata import DETAIL_COLUMNS, ReportData
from saperlipopette.textio import printable

PALETTE = ["#486581", "#4098d7", "#e0a458", "#d1495b", "#3eb489", "#829ab1", "#7c6ba8", "#2cb1bf"]
SEV_COLOR = {"critical": "#d1495b", "high": "#e0a458", "medium": "#f2c14e", "info": "#4098d7"}
# Status pie, same semantic mapping as the Excel report.
STATUS_COLOR = {
    "cracked": "#d1495b", "partial": "#e0a458", "to_crack": "#4098d7",
    "password_disabled": "#829ab1", "no hash": "#cbd5e0",
}  # fmt: skip

# Per-value badge colours for the account columns (Status / Type / Lock / Validity / Exploitable).
_BADGE = {
    "cracked": "#d1495b", "partial": "#e0a458", "to_crack": "#4098d7",
    "password_disabled": "#829ab1", "no hash": "#cbd5e0",
    "Dialog": "#4098d7", "System": "#7c6ba8", "Communication": "#2cb1bf",
    "Service": "#e0a458", "Reference": "#829ab1",
    "unlocked": "#e0a458", "locked": "#829ab1",
    "valid": "#3eb489", "expired": "#829ab1", "not yet valid": "#b0b8c4",
    "yes": "#d1495b", "RFC only": "#e0a458", "no": "#cbd5e0",
}  # fmt: skip
_LIGHT_BG = {"#cbd5e0", "#b0b8c4"}  # these need dark text
_HASH_PILL = {"BCODE": "#d1495b", "PASSCODE": "#e0a458", "PWDSALTEDHASH": "#3eb489"}
_BADGE_COLS = ("Type", "Status", "Exploitable", "Lock", "Validity")
_LANG = "en"


def _t(key, **kw):
    return i18n.t(_LANG, key, **kw)


def _esc(value: object) -> str:
    return html.escape(printable("" if value is None else str(value)))


def _attr(value: object) -> str:
    """Escape a value for use inside a double-quoted HTML attribute (quotes included)."""
    return html.escape(printable("" if value is None else str(value)), quote=True)


def _badge(value: object) -> str:
    """A coloured pill for a known categorical value, or '' if the value has no mapping."""
    color = _BADGE.get(str(value))
    if not color:
        return ""
    txt = "#1b2733" if color in _LIGHT_BG else "#fff"
    return f"<span class='b' style='background:{color};color:{txt}'>{_esc(i18n.value_label(_LANG, value))}</span>"


_ITEM_RE = re.compile(r"^([A-Za-z0-9_]{1,12}/\d{1,4})\s+(\S+)(.*)$", re.S)


def _combo_chips(label: str) -> str:
    """Colour-coded pills (by hash strength) instead of a '+'-joined string."""
    if label == "no hash":
        return "<span class='b' style='background:#829ab1;color:#fff'>no hash</span>"
    base = label[:-5] if label.endswith(" only") else label
    out = []
    for k in base.split("+"):
        c = _HASH_PILL.get(k, "#486581")
        out.append(f"<span class='b' style='background:{c};color:#fff'>{_esc(k)}</span>")
    return " ".join(out)


def _finding_copy(login: str) -> str:
    return f"<button class='copy' data-copy=\"{_attr(login)}\" title='Copy login'>{_esc(login)}</button>"


def _finding_row(item: str) -> str:
    m = _ITEM_RE.match(item)
    if not m:
        return f"<tr><td colspan='3'>{_esc(item)}</td></tr>"
    sysid, login, rest = m.groups()
    return (
        f"<tr><td class='muted'>{_esc(sysid)}</td><td>{_finding_copy(login)}</td>"
        f"<td>{_esc(rest.lstrip())}</td></tr>"
    )


def _finding_grouped(f: object) -> str:
    """Group the policy finding by generalised problem type; show each account's own age in a column."""
    age_re = re.compile(r"(\d+)d ago")
    groups: dict[str, list[tuple[str, str]]] = {}
    for it in f.items:
        label, _, note = it.partition(": ")
        m = age_re.search(note)
        detail = f"{m.group(1)}d ago" if m else ""
        key = age_re.sub("Nd ago", note)  # generalise the per-account age so like problems group together
        groups.setdefault(key or "-", []).append((label, detail))
    ordered = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    summary = "".join(f"<li>{_esc(k)} <span class='pill'>{len(v)}</span></li>" for k, v in ordered)
    parts = []
    for gi, (key, entries) in enumerate(ordered):
        color = PALETTE[gi % len(PALETTE)]
        rows = []
        for label, detail in entries:
            m = re.match(r"^(\S+/\d{1,4})\s+(.*)$", label)
            sysid, login = (m.group(1), m.group(2)) if m else ("", label)
            rows.append(
                f"<tr><td class='muted'>{_esc(sysid)}</td><td>{_finding_copy(login)}</td>"
                f"<td class='muted'>{_esc(detail)}</td></tr>"
            )
        parts.append(
            f"<tr><td colspan='3' class='grp' style='background:{color};color:#fff'>{_esc(key)} "
            f"<span class='pill'>{len(entries)}</span></td></tr>" + "".join(rows)
        )
    return (
        f"<p class='muted'>{_t('findings.problem_types')}</p><ul class='problems'>" + summary + "</ul>"
        f"<table class='fnd'><thead><tr><th>{_t('findings.col_system')}</th>"
        f"<th>{_t('findings.col_account')}</th><th>{_t('findings.col_age')}</th></tr></thead>"
        f"<tbody>{''.join(parts)}</tbody></table>"
    )


def _finding_body(f: object, color: str) -> str:
    if getattr(f, "key", "") == "policy_unusable":
        return _finding_grouped(f)
    rows = "".join(_finding_row(it) for it in f.items)
    return (
        f"<table class='fnd'><thead><tr><th>{_t('findings.col_system')}</th>"
        f"<th>{_t('findings.col_account')}</th><th>{_t('findings.col_detail')}</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _svg_stacked_bars(stats: list, width: int = 1120) -> str:
    """One horizontal bar per system (segmented by status) plus a combined 'All systems' total bar."""
    if not stats:
        return "<p class='muted'>No data.</p>"
    entries = [(f"{st.sid}/{st.mandt}", st.by_status, st.accounts) for st in stats]
    if len(stats) > 1:
        combined: dict[str, int] = {}
        for st in stats:
            for k, v in st.by_status.items():
                combined[k] = combined.get(k, 0) + v
        entries.append((_t("ov.all_systems"), combined, sum(st.accounts for st in stats)))
    total_added = len(stats) > 1
    maxv = max(t for _, _, t in entries) or 1
    row_h, pad_l, pad_r, pad_t = 46, 220, 70, 14
    height = pad_t * 2 + row_h * len(entries)
    scale = (width - pad_l - pad_r) / maxv
    parts = []
    for i, (label, by_status, total) in enumerate(entries):
        y = pad_t + i * row_h
        mid = y + row_h / 2 + 4
        is_total = total_added and i == len(entries) - 1
        weight = "700" if is_total else "400"
        if is_total:
            parts.append(
                f"<line x1='{pad_l - 4}' y1='{y + 2}' x2='{width - 10}' y2='{y + 2}' stroke='#cbd5e0'/>"
            )
        parts.append(
            f"<text x='{pad_l - 8}' y='{mid:.0f}' font-size='15' font-weight='{weight}' "
            f"text-anchor='end' fill='#1b2733'>{_esc(label)}</text>"
        )
        x = pad_l
        for status in STATUSES:
            c = by_status.get(status, 0)
            if not c:
                continue
            w = c * scale
            color = STATUS_COLOR.get(status, "#6c6c6c")
            parts.append(
                f"<rect class='seg' data-status='{_attr(status)}' data-count='{c}' data-total='{total}' "
                f"data-scope='{_attr(label)}' x='{x:.1f}' y='{y + 6}' width='{w:.1f}' height='{row_h - 14}' "
                f"fill='{color}'><title>{_esc(label)} — {_esc(i18n.value_label(_LANG, status))}: {c}</title></rect>"
            )
            x += w
        parts.append(
            f"<text x='{x + 6:.1f}' y='{mid:.0f}' font-size='14' font-weight='{weight}' "
            f"fill='#1b2733'>{total}</text>"
        )
    return (
        f"<svg viewBox='0 0 {width} {height}' width='100%' role='img' style='max-width:{width}px'>"
        + "".join(parts)
        + "</svg>"
    )


def _status_legend(status_series: list[tuple[str, int]]) -> str:
    """Shared, interactive legend: hovering a status highlights its pie slice and all bar segments."""
    total = sum(v for _, v in status_series) or 1
    scope = _attr(_t("ov.scope_overall"))
    rows = "".join(
        f"<div class='slegrow' data-status='{_attr(k)}' data-count='{v}' data-total='{total}' data-scope='{scope}'>"
        f"<span class='sw' style='background:{STATUS_COLOR.get(k, '#6c6c6c')}'></span>"
        f"{_esc(i18n.value_label(_LANG, k))} — <b>{v}</b> ({round(v * 100 / total)}%)</div>"
        for k, v in status_series
    )
    return f"<div class='statuslegend'>{rows}</div>"


def _svg_pie(series: list[tuple[str, int]], size: int = 180, colors: list[str] | None = None) -> str:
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
                f"<circle class='slice' data-slice='{i}' cx='{cx}' cy='{cy}' r='{r}' fill='{color}'>"
                f"<title>{_esc(label)}: {v}</title></circle>"
            )
        else:
            slices.append(
                f"<path class='slice' data-slice='{i}' d='M{cx},{cy} L{x1:.2f},{y1:.2f} "
                f"A{r},{r} 0 {large},1 {x2:.2f},{y2:.2f} Z' fill='{color}'>"
                f"<title>{_esc(label)}: {v}</title></path>"
            )
        legend.append(
            f"<div class='legrow' data-leg='{i}'><span class='sw' style='background:{color}'></span>"
            f"{_esc(label)} — <b>{v}</b> ({frac * 100:.0f}%)</div>"
        )
        angle = a2
    return (
        f"<div class='pie'><svg viewBox='0 0 {size} {size}' width='{size}' height='{size}' role='img'>"
        f"{''.join(slices)}</svg><div class='legend'>{''.join(legend)}</div></div>"
    )


CSS = """
:root{--navy:#243b53;--grey:#627d98}
*{box-sizing:border-box}body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1b2733;background:#f4f7fa}
header{background:var(--navy);color:#fff;padding:20px 28px}header h1{margin:0;font-size:20px}header .meta{opacity:.8;font-size:13px;margin-top:4px}
nav.nav{position:sticky;top:0;z-index:5;background:#fff;border-bottom:1px solid #dbe4ee;display:flex;flex-wrap:wrap;gap:4px;padding:8px 28px}
nav.nav a{color:var(--navy);text-decoration:none;font-size:13px;font-weight:600;padding:6px 12px;border-radius:6px}
nav.nav a:hover{background:#eef2f7}
main{max-width:1600px;margin:0 auto;padding:20px 28px}
h2{color:var(--navy);border-bottom:2px solid #dbe4ee;padding-bottom:6px;margin-top:40px;scroll-margin-top:52px}
section{scroll-margin-top:52px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:12px 0;background:#fff}
th{background:var(--navy);color:#fff;text-align:left;padding:6px 8px;position:sticky;top:0}
td{padding:5px 8px;border-bottom:1px solid #eee;white-space:nowrap}
tr:nth-child(even) td{background:#f0f4f8}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:14px 0}
.card{background:#fff;border:1px solid #dbe4ee;border-radius:8px;padding:14px 18px;min-width:150px}
.card .n{font-size:26px;font-weight:700;color:var(--navy)}.card .l{color:var(--grey);font-size:12px}
.charts{display:flex;gap:28px;flex-wrap:wrap;align-items:flex-start}
.pie{display:block}.pie svg{display:block}.legend{font-size:13px;margin-top:8px}.legend div{margin:2px 0;padding:1px 5px;border-radius:4px}
.statuslegend{display:flex;flex-wrap:wrap;gap:4px 14px;margin:12px 0 4px;font-size:13px}
.slegrow{cursor:pointer;border-radius:4px;padding:2px 8px;transition:opacity .15s}.slegrow:hover{background:#eef2f7}
.slice,.seg{transition:opacity .15s}
.sw{display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:6px;vertical-align:middle}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:700}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88em;background:#eef2f7;padding:1px 5px;border-radius:4px;color:var(--navy)}
.muted{color:var(--grey)}.scroll{overflow:auto;max-height:520px;border:1px solid #dbe4ee;border-radius:6px}
details{background:#fff;border:1px solid #dbe4ee;border-radius:6px;margin:8px 0;padding:4px 10px}
summary{cursor:pointer;font-weight:600;padding:6px 0}
.pill{display:inline-block;background:#d6e2f0;border:1px solid #b9cbe0;border-radius:4px;padding:1px 7px;margin:1px 2px;font-size:12px;color:var(--navy)}
table.fnd th{position:static;background:#5b7083}td.grp{background:#eef2f7;font-weight:600;color:var(--navy)}
tr.tot td{border-top:2px solid #9fb3c8;background:#eef2f7}
tr.sharedpw td{background:#fde7e9}
.pwgrp{display:inline-block;vertical-align:top;margin:0 18px 4px 0}.pwgrp .sys{display:inline-block;color:var(--grey);font-size:12px;margin-right:6px}.pwgrp .copy{margin:1px 3px 1px 0}
a[data-goto-finding]{color:#1a4f9c;font-weight:600;text-decoration:underline}
.mini{max-width:440px}.wide{max-width:980px}.wide td{white-space:normal}
button.copy,button.cmd{font:inherit;border:none;background:none;cursor:pointer;color:var(--navy);padding:0}
button.copy{font-weight:600;text-decoration:underline dotted}
button.copy:hover,button.cmd:hover{color:#4098d7}
button.cmd{font-size:12px;opacity:.55;margin-left:4px}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--navy);color:#fff;padding:8px 14px;border-radius:8px;font-size:13px;opacity:0;transition:opacity .2s;pointer-events:none}
.toast.show{opacity:1}
nav.nav a.active{background:#eef2f7}
.fbar{margin:8px 0}.filter{padding:5px 8px;border:1px solid #cbd5e0;border-radius:6px;font:inherit;width:240px}
.statusdd{position:relative;display:inline-block;margin-left:8px}
.ddbtn{padding:5px 10px;border:1px solid #cbd5e0;border-radius:6px;font:inherit;background:#fff;color:#1b2733;cursor:pointer;display:inline-flex;align-items:center;gap:8px}
.ddbtn:hover{border-color:#9fb3c8}.ddbtn:focus,.filter:focus{outline:none;border-color:#4098d7}.ddcaret{color:#627d98;font-size:11px}
.ddmenu{position:absolute;z-index:10;top:calc(100% + 4px);left:0;min-width:180px;background:#fff;border:1px solid #cbd5e0;border-radius:8px;box-shadow:0 6px 20px rgba(36,59,83,.15);padding:4px;display:none}
.ddmenu.open{display:block}.ddopt{display:flex;align-items:center;gap:8px;padding:6px 10px;border-radius:5px;cursor:pointer;font-size:13px}.ddopt:hover{background:#eef2f7}
.problems{margin:4px 0 10px}.problems li{margin:2px 0;font-size:13px}
table.sortable th{cursor:pointer}table.sortable th[data-dir=asc]::after{content:' ▲';font-size:9px}table.sortable th[data-dir=desc]::after{content:' ▼';font-size:9px}
.slice{transition:opacity .15s}.legrow{border-radius:4px;padding:1px 3px}.legrow:hover{background:#eef2f7}
.findings-wrap{display:flex;gap:20px;align-items:flex-start}
.findings-nav{flex:0 0 240px;position:sticky;top:56px;max-height:82vh;overflow:auto;overscroll-behavior:contain;font-size:13px;border-right:1px solid #dbe4ee;padding-right:8px}
.findings-nav a{display:block;color:var(--navy);text-decoration:none;padding:4px 6px;border-radius:5px}.findings-nav a:hover{background:#eef2f7}
.findings-body{flex:1 1 auto;min-width:0}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
@media(max-width:800px){.findings-wrap{flex-direction:column}.findings-nav{position:static;flex:auto;border-right:none}}
"""

JS = """
<script>
const toast=(m)=>{const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');
clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),1300)};
document.addEventListener('click',(e)=>{const el=e.target.closest('[data-copy]');if(!el)return;
const v=el.getAttribute('data-copy');const ok=()=>toast('Copied: '+(v.length>48?v.slice(0,48)+'…':v));
if(navigator.clipboard){navigator.clipboard.writeText(v).then(ok).catch(()=>fb());}else{fb();}
function fb(){const ta=document.createElement('textarea');ta.value=v;document.body.appendChild(ta);
ta.select();try{document.execCommand('copy');ok();}catch(_){}ta.remove();}});
const _secs=[...document.querySelectorAll('main > section')];
const _nav=[...document.querySelectorAll('nav.nav a')];
function _show(id){if(!document.getElementById(id))id='overview';
_secs.forEach(s=>{s.style.display=s.id===id?'':'none';});
_nav.forEach(a=>a.classList.toggle('active',a.getAttribute('href')==='#'+id));window.scrollTo(0,0);}
_nav.forEach(a=>a.addEventListener('click',(e)=>{e.preventDefault();const id=a.getAttribute('href').slice(1);history.replaceState(null,'','#'+id);_show(id);}));
_show((location.hash||'#overview').slice(1));
document.querySelectorAll('[data-goto-finding]').forEach(a=>a.addEventListener('click',(e)=>{e.preventDefault();const k=a.getAttribute('data-goto-finding');_show('findings');const t=document.getElementById('finding-'+k);if(t){t.open=true;t.scrollIntoView({behavior:'smooth',block:'start'});}}));
document.querySelectorAll('.findings-nav a').forEach(a=>a.addEventListener('click',(e)=>{e.preventDefault();const t=document.getElementById(a.getAttribute('href').slice(1));if(t){if(t.tagName==='DETAILS')t.open=true;t.scrollIntoView({behavior:'smooth',block:'start'});}}));
function acctFilter(box){const table=box.querySelector('table');if(!table)return;
const q=((box.querySelector('.filter')||{}).value||'').trim().toLowerCase();
const dd=box.querySelector('.statusdd');const sf=dd?dd.getAttribute('data-value'):'';
const heads=[...table.tHead.rows[0].cells].map(c=>c.textContent.trim());const sidx=heads.indexOf('Status');const bnidx=heads.indexOf('BNAME');let n=0;
[...table.tBodies[0].rows].forEach(tr=>{const okq=!q||(bnidx>=0&&tr.cells[bnidx].textContent.toLowerCase().includes(q));
const oks=!sf||(sidx>=0&&tr.cells[sidx].textContent.trim()===sf);const v=okq&&oks;tr.style.display=v?'':'none';if(v)n++;});
const c=box.querySelector('.fcount');if(c)c.textContent=(q||sf)?(n+' shown'):'';}
document.querySelectorAll('details .fbar').forEach(bar=>{const box=bar.closest('details');
const i=bar.querySelector('.filter');if(i)i.addEventListener('input',()=>acctFilter(box));
const dd=bar.querySelector('.statusdd');if(dd){const btn=dd.querySelector('.ddbtn'),menu=dd.querySelector('.ddmenu');
btn.addEventListener('click',(e)=>{e.stopPropagation();document.querySelectorAll('.ddmenu.open').forEach(m=>{if(m!==menu)m.classList.remove('open');});menu.classList.toggle('open');});
dd.querySelectorAll('.ddopt').forEach(o=>o.addEventListener('click',()=>{dd.setAttribute('data-value',o.getAttribute('data-value'));btn.firstChild.textContent=o.textContent||'All statuses';menu.classList.remove('open');acctFilter(box);}));}});
document.addEventListener('click',()=>document.querySelectorAll('.ddmenu.open').forEach(m=>m.classList.remove('open')));
document.querySelectorAll('table.sortable th').forEach(th=>th.addEventListener('click',()=>{
const table=th.closest('table'),tb=table.tBodies[0],idx=th.cellIndex,num=th.dataset.type==='num';
const dir=th.dataset.dir==='asc'?'desc':'asc';
[...th.parentElement.cells].forEach(c=>{if(c!==th)c.removeAttribute('data-dir');});th.dataset.dir=dir;
[...tb.rows].sort((a,b)=>{let x=a.cells[idx].textContent.trim(),y=b.cells[idx].textContent.trim();
if(num){x=parseFloat(x)||0;y=parseFloat(y)||0;return dir==='asc'?x-y:y-x;}
return dir==='asc'?x.localeCompare(y):y.localeCompare(x);}).forEach(r=>tb.appendChild(r));}));
document.querySelectorAll('.pie').forEach(p=>{const sl=[...p.querySelectorAll('[data-slice]')];const lg=[...p.querySelectorAll('[data-leg]')];
const hi=(i)=>{sl.forEach(s=>s.style.opacity=(s.dataset.slice===i?'1':'.25'));lg.forEach(l=>{const on=l.dataset.leg===i;l.style.opacity=on?'1':'.35';l.style.background=on?'#eef2f7':'';});};
const rs=()=>{sl.forEach(s=>s.style.opacity='1');lg.forEach(l=>{l.style.opacity='1';l.style.background='';});};
lg.forEach(l=>{l.addEventListener('mouseenter',()=>hi(l.dataset.leg));l.addEventListener('mouseleave',rs);});
sl.forEach(s=>{s.style.cursor='pointer';s.addEventListener('mouseenter',()=>hi(s.dataset.slice));s.addEventListener('mouseleave',rs);});});
(function(){const segs=[...document.querySelectorAll('.seg')];const blegs=[...document.querySelectorAll('.slegrow')];const out=document.getElementById('barreadout');
const read=(el)=>{if(!out||!el)return;const st=el.getAttribute('data-status'),c=+el.getAttribute('data-count')||0,t=+el.getAttribute('data-total')||0,sc=el.getAttribute('data-scope')||'';const p=t?Math.round(c*100/t):0;out.textContent=sc+' \u2014 '+((window.SL&&SL[st])||st)+': '+c+' ('+p+'% '+((window.SYSW)||'of system')+')';};
segs.forEach(s=>{s.style.cursor='pointer';
s.addEventListener('mouseenter',()=>{s.style.stroke='#fff';s.style.strokeWidth='2';s.style.filter='brightness(1.08)';read(s);});
s.addEventListener('mouseleave',()=>{s.style.stroke='';s.style.strokeWidth='';s.style.filter='';if(out)out.textContent='';});});
const hiB=(st)=>segs.forEach(s=>s.style.opacity=(s.getAttribute('data-status')===st?'1':'.18'));
const rsB=()=>segs.forEach(s=>s.style.opacity='1');
blegs.forEach(l=>{l.style.cursor='pointer';l.addEventListener('mouseenter',()=>hiB(l.getAttribute('data-status')));l.addEventListener('mouseleave',rsB);});})();
</script>
"""

DATA_HELP = """
<section id="collect"><h2>Collecting the data</h2>
<p class="muted">Every input is an offline table/report export. Columns are matched by name, so export the
<b>full column set</b> (do not deselect columns). Prefer <b>Unconverted</b>; <b>Text with tabs</b> also works.</p>
<table class="wide"><thead><tr><th>Data</th><th>Transaction</th><th>How to export</th></tr></thead><tbody>
<tr><td>Accounts (USR02)</td><td>SE16 / SE16N / SE17</td><td>Open USR02, download the list (Unconverted or Text with tabs). Exporting <b>all columns</b> also brings PWDSALTEDHASH and <code>SECURITY_POLICY</code>. SE16N has no MANDT, so pass <code>--mandant</code>.</td></tr>
<tr><td>Password history (USH02)</td><td>SE16 / SE17</td><td>Same on USH02; import with <code>import ush02</code> (its hashes become history).</td></tr>
<tr><td>Authorizations (SUIM)</td><td>SUIM</td><td>Users by authorization values / by transaction for the critical tcodes; export the user list.</td></tr>
<tr><td>Password policy (RSPARAM)</td><td>SA38 &rarr; RSPARAM / RSPFPAR, or RZ11</td><td>Run the report (or read RZ11), export the parameter list; import with <code>import params</code>.</td></tr>
<tr><td>Security policies (detail)</td><td>SECPOL, or SE16 on <code>SECPOL</code> / <code>SECPOLATTR</code></td><td>Transaction <code>SECPOL</code> shows each policy&rsquo;s attributes; or export tables <code>SECPOL</code> (policies) and <code>SECPOLATTR</code> (attribute &rarr; value). Not imported yet &mdash; USR02 only gives the per-user assignment.</td></tr>
</tbody></table>
<p class="muted">Then <code>saperlipopette import auto exports/*</code> auto-detects each file's type.</p>
</section>
"""


LEGEND = """
<section id="legend"><h2>Legend</h2>
<p class="muted">How to read the account columns and hash variants.</p>
<h3 class="muted">CODVN — SAP password code version (which hash the kernel checks at logon)</h3>
<table class="wide"><thead><tr><th>CODVN</th><th>Reference hash</th><th>Algorithm</th><th>hashcat</th><th>john</th></tr></thead><tbody>
<tr><td>A–E</td><td>BCODE</td><td>Legacy MD5 ("code B" is the usual one; A/C/D/E are rare)</td><td>7700</td><td>sapb</td></tr>
<tr><td>F</td><td>PASSCODE</td><td>SHA-1, salt = username</td><td>7800</td><td>sapg</td></tr>
<tr><td>G</td><td>PASSCODE (BCODE also kept)</td><td>SHA-1, salt = username</td><td>7800</td><td>sapg</td></tr>
<tr><td>H</td><td>PWDSALTEDHASH</td><td>iSSHA-1 <code>{x-issha,1024}</code></td><td>10300</td><td>saph</td></tr>
<tr><td>I</td><td>PWDSALTEDHASH (PASSCODE + BCODE also kept)</td><td>iSSHA-1 / iSSHA-512</td><td>10300 / 35000</td><td>saph</td></tr>
<tr><td>X</td><td>—</td><td>Password logon disabled</td><td>—</td><td>—</td></tr>
</tbody></table>
<p class="muted"><b>Partial hashes:</b> modes <b>7701</b> / <b>7801</b> are the same BCODE / PASSCODE algorithms but for truncated "half hashes" read via RFC_READ_TABLE. This tool exports the full hash from USR02, so 7700 / 7800 apply; 7701 / 7801 are only needed when you only have the partial hash. There is no SAP mode 7001 or 8001.</p>
<p class="muted">The <b>Reference hash</b> column shows <code>&lt;type&gt; &lt;variant&gt;</code>. The variant is the SAP
code version: for BCODE the CODVN letter (A–E), for PASSCODE F/G, and for PWDSALTEDHASH the salted scheme
(<code>{x-issha,1024}</code> → <code>x-issha-1024</code>, <code>{x-isSHA512,15000}</code> → <code>x-issha512-15000</code>).
A lower CODVN = weaker, faster-to-crack hash.</p>
<h3 class="muted">Account type (USTYP)</h3>
<table class="wide"><thead><tr><th>Code</th><th>Type</th><th>Meaning</th></tr></thead><tbody>
<tr><td>A</td><td>Dialog</td><td>Interactive user (SAP GUI logon)</td></tr>
<tr><td>B</td><td>System</td><td>Background / system processing, RFC, batch — no dialog logon</td></tr>
<tr><td>C</td><td>Communication</td><td>RFC / system-to-system communication — no dialog logon</td></tr>
<tr><td>S</td><td>Service</td><td>Shared, dialog-capable service account; exempt from some policy checks</td></tr>
<tr><td>L</td><td>Reference</td><td>Reference user granting extra authorizations — cannot log on</td></tr>
</tbody></table>
<h3 class="muted">Other columns</h3>
<ul>
<li><b>Score</b> — triage priority: exploitability × account-type weight × severity of the account's critical TCODES.
Higher = attack first; it is the sort order of the table.</li>
<li><b>Exploitable</b> — <span class="b" style="background:#d1495b;color:#fff">yes</span> = usable AND password known ·
<span class="b" style="background:#e0a458;color:#fff">RFC only</span> = usable but only over RFC (type System/Communication) ·
<span class="b" style="background:#cbd5e0;color:#1b2733">no</span>.</li>
<li><b>Statut</b> —
<span class="b" style="background:#d1495b;color:#fff">cassé</span>
<span class="b" style="background:#e0a458;color:#fff">partiel</span>
<span class="b" style="background:#4098d7;color:#fff">à casser</span>
<span class="b" style="background:#829ab1;color:#fff">mot de passe désactivé</span>
<span class="b" style="background:#cbd5e0;color:#1b2733">pas de hash</span>.</li>
</ul>
</section>
"""


LEGEND_FR = """
<section id="legend"><h2>Légende</h2>
<p class="muted">Comment lire les colonnes de comptes et les variantes de hash.</p>
<h3 class="muted">CODVN — version du code de mot de passe SAP (quel hash le noyau vérifie à la connexion)</h3>
<table class="wide"><thead><tr><th>CODVN</th><th>Hash de référence</th><th>Algorithme</th><th>hashcat</th><th>john</th></tr></thead><tbody>
<tr><td>A–E</td><td>BCODE</td><td>MD5 legacy (« code B » le plus courant ; A/C/D/E rares)</td><td>7700</td><td>sapb</td></tr>
<tr><td>F</td><td>PASSCODE</td><td>SHA-1, sel = nom d'utilisateur</td><td>7800</td><td>sapg</td></tr>
<tr><td>G</td><td>PASSCODE (BCODE conservé aussi)</td><td>SHA-1, sel = nom d'utilisateur</td><td>7800</td><td>sapg</td></tr>
<tr><td>H</td><td>PWDSALTEDHASH</td><td>iSSHA-1 <code>{x-issha,1024}</code></td><td>10300</td><td>saph</td></tr>
<tr><td>I</td><td>PWDSALTEDHASH (PASSCODE + BCODE conservés)</td><td>iSSHA-1 / iSSHA-512</td><td>10300 / 35000</td><td>saph</td></tr>
<tr><td>X</td><td>—</td><td>Connexion par mot de passe désactivée</td><td>—</td><td>—</td></tr>
</tbody></table>
<p class="muted"><b>Hashs partiels :</b> les modes <b>7701</b> / <b>7801</b> sont les mêmes algorithmes BCODE / PASSCODE mais pour des « demi-hashs » tronqués lus via RFC_READ_TABLE. Cet outil exporte le hash complet depuis USR02, donc 7700 / 7800 s'appliquent ; 7701 / 7801 ne servent que si vous n'avez que le hash partiel. Il n'existe pas de mode SAP 7001 ni 8001.</p>
<p class="muted">La colonne <b>Hash de référence</b> affiche <code>&lt;type&gt; &lt;variante&gt;</code>. La variante est la version du code SAP : pour BCODE la lettre CODVN (A–E), pour PASSCODE F/G, et pour PWDSALTEDHASH le schéma salé (<code>{x-issha,1024}</code> → <code>x-issha-1024</code>, <code>{x-isSHA512,15000}</code> → <code>x-issha512-15000</code>). Un CODVN plus bas = hash plus faible, plus rapide à casser.</p>
<h3 class="muted">Type de compte (USTYP)</h3>
<table class="wide"><thead><tr><th>Code</th><th>Type</th><th>Signification</th></tr></thead><tbody>
<tr><td>A</td><td>Dialog</td><td>Utilisateur interactif (connexion SAP GUI)</td></tr>
<tr><td>B</td><td>System</td><td>Traitement de fond / système, RFC, batch — pas de connexion dialog</td></tr>
<tr><td>C</td><td>Communication</td><td>RFC / communication système à système — pas de connexion dialog</td></tr>
<tr><td>S</td><td>Service</td><td>Compte de service partagé, connexion dialog possible ; exempté de certains contrôles de politique</td></tr>
<tr><td>L</td><td>Reference</td><td>Utilisateur de référence accordant des autorisations supplémentaires — ne peut pas se connecter</td></tr>
</tbody></table>
<h3 class="muted">Autres colonnes</h3>
<ul>
<li><b>Score</b> — priorité de triage : exploitabilité × poids du type de compte × gravité des TCODES critiques du compte. Plus élevé = à attaquer en premier ; c'est l'ordre de tri du tableau.</li>
<li><b>Exploitable</b> — <span class="b" style="background:#d1495b;color:#fff">yes</span> = utilisable ET mot de passe connu ·
<span class="b" style="background:#e0a458;color:#fff">RFC only</span> = utilisable mais seulement via RFC (type System/Communication) ·
<span class="b" style="background:#cbd5e0;color:#1b2733">no</span>.</li>
<li><b>Statut</b> —
<span class="b" style="background:#d1495b;color:#fff">cassé</span>
<span class="b" style="background:#e0a458;color:#fff">partiel</span>
<span class="b" style="background:#4098d7;color:#fff">à casser</span>
<span class="b" style="background:#829ab1;color:#fff">mot de passe désactivé</span>
<span class="b" style="background:#cbd5e0;color:#1b2733">pas de hash</span>.</li>
</ul>
</section>
"""


DATA_HELP_FR = """
<section id="collect"><h2>Récupérer les données</h2>
<p class="muted">Chaque entrée est un export hors-ligne de table/report. Les colonnes sont appariées par nom, donc exportez
<b>toutes les colonnes</b> (ne désélectionnez rien). Préférez <b>Unconverted</b> ; <b>Text with tabs</b> fonctionne aussi.</p>
<table class="wide"><thead><tr><th>Donnée</th><th>Transaction</th><th>Comment exporter</th></tr></thead><tbody>
<tr><td>Comptes (USR02)</td><td>SE16 / SE16N / SE17</td><td>Ouvrir USR02, télécharger la liste (Unconverted ou Text with tabs). Exporter <b>toutes les colonnes</b> apporte aussi PWDSALTEDHASH et <code>SECURITY_POLICY</code>. SE16N n'a pas de MANDT, donc passez <code>--mandant</code>.</td></tr>
<tr><td>Historique des mots de passe (USH02)</td><td>SE16 / SE17</td><td>Idem sur USH02 ; importer avec <code>import ush02</code> (ses hashs deviennent l'historique).</td></tr>
<tr><td>Autorisations (SUIM)</td><td>SUIM</td><td>Utilisateurs par valeurs d'autorisation / par transaction pour les tcodes critiques ; exporter la liste des utilisateurs.</td></tr>
<tr><td>Politique de mot de passe (RSPARAM)</td><td>SA38 &rarr; RSPARAM / RSPFPAR, ou RZ11</td><td>Lancer le report (ou lire RZ11), exporter la liste des paramètres ; importer avec <code>import params</code>.</td></tr>
<tr><td>Politiques de sécurité (détail)</td><td>SECPOL, ou SE16 sur <code>SECPOL</code> / <code>SECPOLATTR</code></td><td>La transaction <code>SECPOL</code> affiche les attributs de chaque politique ; ou exporter les tables <code>SECPOL</code> (politiques) et <code>SECPOLATTR</code> (attribut &rarr; valeur). Pas encore importé — USR02 ne donne que l'affectation par compte.</td></tr>
</tbody></table>
<p class="muted">Puis <code>saperlipopette import auto exports/*</code> détecte automatiquement le type de chaque fichier.</p>
</section>
"""


def _detail_table(data: ReportData, sid: str, mandt: str, since: str | None = None) -> str:
    rows = data.rows_for(sid, mandt)
    if not rows:
        return "<p class='muted'>No account.</p>"
    since10 = (since or "")[:10]
    crk_col = DETAIL_COLUMNS.index("Cracked")
    bn_col = DETAIL_COLUMNS.index("BNAME")
    badge_cols = {DETAIL_COLUMNS.index(n) for n in _BADGE_COLS}
    num_cols = {DETAIL_COLUMNS.index("Score")}
    # keep only columns with at least one non-empty value (drops e.g. Cracked when nothing is cracked)
    keep = [i for i in range(len(DETAIL_COLUMNS)) if any((r[i] or "").strip() for r in rows)]
    head_cells = []
    for i in keep:
        t = " data-type='num'" if i in num_cols else ""
        head_cells.append(f"<th{t}>{_esc(i18n.col_label(_LANG, DETAIL_COLUMNS[i]))}</th>")
    head = "".join(head_cells)
    body = []
    for row in rows:
        is_new = bool(since10) and bool(row[crk_col]) and row[crk_col] >= since10
        cells = []
        for i in keep:
            v = row[i]
            if i == bn_col:
                cmd = f"saperlipopette users --sid {sid} -m {mandt} -u '{v}'"
                nb = " <span class='b' style='background:#d1495b;color:#fff'>NEW</span>" if is_new else ""
                cells.append(
                    f"<td><button class='copy' data-copy=\"{_attr(v)}\" title='Copy login'>{_esc(v)}</button>"
                    f"<button class='cmd' data-copy=\"{_attr(cmd)}\" "
                    f"title='Copy CLI command to show this account'>⧉</button>{nb}</td>"
                )
            elif i in badge_cols and (bd := _badge(v)):
                cells.append(f"<td>{bd}</td>")
            else:
                cells.append(f"<td>{_esc(v)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return (
        "<div class='scroll'><table class='acct sortable'><thead><tr>"
        f"{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
    )


def build_html(data: ReportData, output: str | Path) -> Path:
    global _LANG
    _LANG = i18n.norm_lang(data.lang)
    status_totals: dict[str, int] = {s: 0 for s in STATUSES}
    for st in data.stats:
        for k, v in st.by_status.items():
            status_totals[k] = status_totals.get(k, 0) + v
    status_series = [(k, v) for k, v in status_totals.items() if v]

    card_data = [
        (_t("card.accounts"), data.total_accounts),
        (_t("card.cracked"), data.total_cracked),
        (_t("card.exploitable"), data.total_exploitable),
        (_t("card.compromised_critical"), sum(1 for s in data.scored if s.exploitable and s.critical)),
        (_t("card.findings"), len(data.findings)),
    ]
    if data.since:
        s10 = data.since[:10]
        new_count = sum(1 for s in data.scored if s.user.cracked_at and s.user.cracked_at[:10] >= s10)
        card_data.append((f"{_t('card.new_since')} {s10}", new_count))
    cards = "".join(
        f"<div class='card'><div class='n'>{n}</div><div class='l'>{_esc(label)}</div></div>"
        for label, n in card_data
    )

    findings_html = []
    for f in data.findings:
        color = SEV_COLOR.get(f.severity, "#2a6fb0")
        body = _finding_body(f, color)
        more = (
            f"<p class='muted'>{_t('findings.showing', shown=len(f.items), count=f.count)}</p>"
            if f.count > len(f.items)
            else ""
        )
        note = f"<p class='muted'>{_esc(f.note)}</p>" if f.note else ""
        owasp = f"<p class='muted'>{_t('findings.owasp')} {_esc(f.owasp)}</p>" if f.owasp else ""
        findings_html.append(
            f"<details open id='finding-{_esc(f.key)}' style='scroll-margin-top:60px'>"
            f"<summary><span class='sev' style='background:{color}'>{_esc(f.severity)}</span> "
            f"{_esc(f.title)} <span class='pill'>{f.count}</span></summary>{note}{owasp}{body}{more}</details>"
        )

    fnav = "".join(
        f"<a href='#finding-{_esc(f.key)}'>"
        f"<span class='dot' style='background:{SEV_COLOR.get(f.severity, '#2a6fb0')}'></span>"
        f"{_esc(f.title)} <span class='pill'>{f.count}</span></a>"
        for f in data.findings
    )
    findings_section = (
        f"<div class='findings-wrap'><nav class='findings-nav'>{fnav}</nav>"
        f"<div class='findings-body'>{''.join(findings_html)}</div></div>"
        if findings_html
        else f"<p class='muted'>{_t('findings.none')}</p>"
    )
    cracked_sc = [
        sc for sc in data.scored if sc.user.status.status.value == "cracked" and sc.user.status.password
    ]
    pw_html = ""
    if cracked_sc:
        counts = Counter(sc.user.status.password for sc in cracked_sc)
        unique = len(counts)
        reused_accounts = sum(c for c in counts.values() if c >= 2)
        by_pw: dict[str, list[tuple[str, str, str]]] = {}
        for sc in cracked_sc:
            by_pw.setdefault(sc.user.status.password, []).append((sc.user.sid, sc.user.mandt, sc.user.bname))

        def _mask(pw: str) -> str:
            return chr(0x2022) * len(pw) if data.hide_pwd else pw

        pw_rows = ""
        cap = 24  # logins shown per password before collapsing to "+N more"
        for rank, (pw, c) in enumerate(counts.most_common(15), 1):
            accts = by_pw.get(pw, [])
            groups: dict[tuple[str, str], list[str]] = {}
            for sid, mandt, bn in accts:
                groups.setdefault((sid, mandt), []).append(bn)
            shown = 0
            blocks = []
            for (sid, mandt), names in groups.items():
                if shown >= cap:
                    break
                take = names[: cap - shown]
                shown += len(take)
                logins = " ".join(
                    f"<button class='copy' data-copy=\"{_attr(bn)}\" title='Copy login'>{_esc(bn)}</button>"
                    for bn in take
                )
                blocks.append(
                    f"<span class='pwgrp'><span class='sys'>{_esc(sid)}/{_esc(mandt)}</span>{logins}</span>"
                )
            more = (
                f" <span class='muted'>+{len(accts) - shown} {_t('pw.more')}</span>"
                if len(accts) > shown
                else ""
            )
            cls = " class='sharedpw'" if c >= 2 else ""
            pw_rows += (
                f"<tr{cls}><td>{rank}</td><td><code>{_esc(_mask(pw))}</code></td>"
                f"<td>{c}</td><td>{''.join(blocks)}{more}</td></tr>"
            )
        has_reused = any(getattr(f, "key", "") == "reused_passwords" for f in data.findings)
        link = (
            f" &mdash; <a href='#' data-goto-finding='reused_passwords'>{_t('pw.see_finding')}</a>"
            if has_reused
            else ""
        )
        pw_html = (
            f"<h3 class='muted'>{_t('pw.title')}</h3>"
            f"<p class='muted'>{_t('pw.intro', cracked=len(cracked_sc), unique=unique, reused=reused_accounts)}{link}.</p>"
            f"<table class='wide'><thead><tr><th>{_t('pw.col_rank')}</th><th>{_t('pw.col_password')}</th>"
            f"<th>{_t('pw.col_accounts')}</th><th>{_t('pw.col_logins')}</th></tr>"
            f"</thead><tbody>{pw_rows}</tbody></table>"
        )
    combo_totals: dict[str, int] = {}
    for st in data.stats:
        for k, v in st.by_hash_combo.items():
            combo_totals[k] = combo_totals.get(k, 0) + v
    if combo_totals:
        cols = list(data.stats)
        head = (
            f"<th>{_t('hashes.col_held')}</th>"
            + "".join(f"<th>{_esc(st.sid)}/{_esc(st.mandt)}</th>" for st in cols)
            + "<th>Total</th>"
        )
        body = ""
        for k, total in sorted(combo_totals.items(), key=lambda kv: -kv[1]):
            cells = "".join(f"<td>{st.by_hash_combo.get(k, 0) or ''}</td>" for st in cols)
            body += f"<tr><td>{_combo_chips(k)}</td>{cells}<td><b>{total}</b></td></tr>"
        grand = sum(st.accounts for st in cols)
        foot = (
            f"<tr class='tot'><td><b>{_t('hashes.all_accounts')}</b></td>"
            + "".join(f"<td><b>{st.accounts}</b></td>" for st in cols)
            + f"<td><b>{grand}</b></td></tr>"
        )
        combo_html = (
            f"<section id='hashes'><h2>{_t('hashes.title')}</h2>"
            f"<p class='muted'>{_t('hashes.intro')}</p>"
            f"<p class='muted'>{_t('hashes.no_hash')}</p>"
            f"<table class='wide'><thead><tr>{head}</tr></thead><tbody>{body}{foot}</tbody></table>"
            + pw_html
            + "</section>"
        )
    else:
        combo_html = ""

    status_opts = "".join(
        f"<div class='ddopt' data-value='{_attr(s)}'>"
        f"<span class='dot' style='background:{STATUS_COLOR.get(s, '#829ab1')}'></span>{_esc(i18n.value_label(_LANG, s))}</div>"
        for s in STATUSES
    )
    param_blocks = []
    for psid, pol in sorted(data.policies.items()):
        weak = dict(policy_weaknesses(pol))
        rows = ""
        for name in POLICY_PARAMS:
            if name in pol:
                note = weak.get(name)
                flag = (
                    f"<span class='b' style='background:#d1495b;color:#fff'>{_t('policy.weak')}</span>"
                    f" {_esc(i18n.reason_label(_LANG, note))}"
                    if note
                    else f"<span class='b' style='background:#3eb489;color:#fff'>{_t('policy.ok')}</span>"
                )
                rows += (
                    f"<tr><td><code>{_esc(name)}</code></td><td>{_esc(pol[name])}</td><td>{flag}</td></tr>"
                )
        param_blocks.append(
            f"<h3 class='muted'>{_esc(_t('policy.instance_params', sid=psid))}</h3>"
            f"<table class='wide'><thead><tr><th>{_t('policy.col_parameter')}</th>"
            f"<th>{_t('policy.col_value')}</th><th>{_t('policy.col_assessment')}</th></tr>"
            f"</thead><tbody>{rows}</tbody></table>"
        )
    if not param_blocks:
        param_blocks.append(f"<p class='muted'>{_t('policy.no_params')}</p>")
    secpol: dict[str, int] = {}
    for sc in data.scored:
        sp = (sc.user.fields.get("SECURITY_POLICY") or "").strip()
        if sp:
            secpol[sp] = secpol.get(sp, 0) + 1
    if secpol:
        sp_rows = "".join(
            f"<tr><td><code>{_esc(n)}</code></td><td>{c}</td></tr>"
            for n, c in sorted(secpol.items(), key=lambda kv: -kv[1])
        )
        param_blocks.append(
            f"<h3 class='muted'>{_t('policy.secpol_title')}</h3>"
            f"<p class='muted'>{_t('policy.secpol_note')}</p>"
            f"<table class='mini'><thead><tr><th>{_t('policy.secpol_policy')}</th>"
            f"<th>{_t('policy.secpol_accounts')}</th></tr></thead>"
            f"<tbody>{sp_rows}</tbody></table>"
        )
    policy_html = (
        f"<section id='policy'><h2>{_t('policy.title')}</h2>"
        f"<p class='muted'>{_t('policy.intro')}</p>" + "".join(param_blocks) + "</section>"
    )

    detail_sections = "".join(
        f"<details><summary>{_esc(_t('accounts.system_client', sid=sid, mandt=mandt, n=len(data.rows_for(sid, mandt))))}</summary>"
        f"<div class='fbar'><input class='filter' placeholder='{_t('accounts.filter')}'> "
        "<span class='statusdd' data-value=''>"
        f"<button type='button' class='ddbtn'>{_t('accounts.all_statuses')}<span class='ddcaret'>▾</span></button>"
        f"<div class='ddmenu'><div class='ddopt' data-value=''>{_t('accounts.all_statuses')}</div>{status_opts}</div></span> "
        "<span class='fcount muted'></span></div>"
        f"{_detail_table(data, sid, mandt, data.since)}</details>"
        for sid, mandt in data.systems
    )

    links = [("overview", _t("nav.overview"))]
    if combo_html:
        links.append(("hashes", _t("nav.hashes")))
    links.append(("policy", _t("nav.policy")))
    links += [
        ("findings", _t("nav.findings")),
        ("accounts", _t("nav.accounts")),
        ("collect", _t("nav.data")),
        ("legend", _t("nav.legend")),
    ]
    nav = "<nav class='nav'>" + "".join(f"<a href='#{i}'>{_esc(t)}</a>" for i, t in links) + "</nav>"

    big_note = f" · {_t('big_dataset')}" if data.total_accounts > 10_000 else ""
    status_legend = _status_legend(status_series)
    sl_json = json.dumps({st: i18n.value_label(_LANG, st) for st in STATUSES}, ensure_ascii=False)
    status_js = f"<script>window.SL={sl_json};window.SYSW={json.dumps(_t('ov.of_system'), ensure_ascii=False)};</script>"
    legend_block = LEGEND if _LANG == "en" else LEGEND_FR
    data_block = DATA_HELP if _LANG == "en" else DATA_HELP_FR
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Saperlipopette report</title><style>{CSS}</style></head><body>
<header><h1>Saperlipopette — {_esc(_t("subtitle"))}</h1><div class="meta">{_esc(_t("generated"))} {_esc(data.generated_at)} · {_esc(_t("offline"))}{big_note}</div></header>
{nav}
<main>
<section id="overview"><div class="cards">{cards}</div>
<h2>{_esc(_t("ov.overview"))}</h2><div class="charts">
<div style="flex:1 1 100%"><h3 class="muted">{_esc(_t("ov.status_per_system"))}</h3>{_svg_stacked_bars(data.stats)}{status_legend}<div id="barreadout" class="muted" style="min-height:18px;font-size:13px;margin-top:4px"></div></div>
</div></section>
{combo_html}
{policy_html}
<section id="findings"><h2>{_esc(_t("findings.title"))}</h2>{findings_section}</section>
<section id="accounts"><h2>{_esc(_t("accounts.title"))}</h2><p class="muted">{_esc(_t("accounts.intro"))}</p>{detail_sections}</section>
{data_block}
{legend_block}
</main>
<div id="toast" class="toast"></div>
{status_js}
{JS}
</body></html>"""
    path = Path(output)
    path.write_text(doc, encoding="utf-8")
    return path
