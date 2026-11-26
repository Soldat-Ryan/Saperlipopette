"""USR02 parsers: SE16, SE16N, SE17 (unconverted, pipes), SE17 (tab-separated), CSV.

All parsers locate the header and map cells by column name (see ``columns.resolve_header``).
They return raw strings; normalization (dates, ints, flags) happens in ``records``.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from saperlipopette.columns import INT_FIELDS, all_cells_known, looks_like_header, resolve_header
from saperlipopette.parsers.repair import fit_cells, fit_padded_tokens, join_continuations
from saperlipopette.textio import TextFile

USR02_FORMATS = ("se16", "se16n", "se17", "se16-tsv", "se17-tsv", "csv")

# SE16 list header block ("Table: / Displayed Fields: 44 of 44 / Fixed Columns / List Width").
_SE16_BLOCK_RE = re.compile(r"Displayed Fields:|Fixed Columns|List Width", re.IGNORECASE)

_TITLE_RE = re.compile(r"^\s*(?P<label>\S.*?)\s{2,}(?P<value>\S.*?)\s*$")
_COUNT_LABEL_RE = re.compile(r"entr|entries|eintr|einträge", re.IGNORECASE)
_TABLE_LABEL_RE = re.compile(r"^(table|tabelle)$", re.IGNORECASE)


class ParseError(ValueError):
    pass


@dataclass(slots=True)
class ParseResult:
    format: str
    rows: list[dict[str, str]]
    announced_count: int | None = None
    table: str | None = None
    warnings: list[str] = field(default_factory=list)
    unknown_columns: list[str] = field(default_factory=list)
    header_leads: dict[str, int] = field(default_factory=dict)
    skipped: int = 0
    repaired: int = 0  # records rebuilt: separator or line feed inside a value (garbage names)

    @property
    def columns(self) -> set[str]:
        cols: set[str] = set()
        for row in self.rows:
            cols.update(row)
        return cols


# --------------------------------------------------------------------------- helpers


def _is_dash(line: str) -> bool:
    s = line.strip(" \r")
    return len(s) >= 5 and set(s) == {"-"}


def _is_blank(line: str) -> bool:
    return not line.strip(" \r\t")


def _split_pipe(line: str) -> list[str]:
    s = line.strip(" ")
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return s.split("|")


def _clean(value: str) -> str:
    # Only spaces are stripped: account names may carry control characters at their edges.
    return value.strip(" ")


# A LEADING space is significant for SAP (" ADMIN" and "ADMIN" are two accounts), trailing spaces
# are not (CHAR fields are right-padded). For every column only the layout margin is removed;
# numeric columns are right-aligned by SAP and fully stripped.
NAME_COLUMNS = frozenset({"BNAME", "ANAME"})


def _leads(header_cells: list[str], names: list[str | None]) -> dict[str, int]:
    """Layout margin before values as printed in the header (1 space in SE17, 0 elsewhere)."""
    return {n: len(c) - len(c.lstrip(" ")) for n, c in zip(names, header_cells, strict=True) if n}


def _value(name: str, cell: str) -> str:
    """Values keep their leading spaces here (layout margin removed later by ``_apply_margins``)."""
    return cell.strip(" ") if name in INT_FIELDS else cell.rstrip(" ")


def _apply_margins(result: ParseResult) -> None:
    """Remove the layout margin in front of values, column by column. The margin is measured on the
    DATA (most common number of leading spaces, checked against the header), so a value that really
    starts with a space (look-alike account, tampered field) keeps it."""
    columns = sorted({c for r in result.rows for c in r} - INT_FIELDS)
    mismatch: list[str] = []
    for col in columns:
        values = [r[col] for r in result.rows if r.get(col, "").strip(" ")]
        if not values:
            continue
        counts: dict[int, int] = {}
        for v in values:
            n = len(v) - len(v.lstrip(" "))
            counts[n] = counts.get(n, 0) + 1
        margin = max(counts, key=lambda n: (counts[n], -n))
        header = result.header_leads.get(col, 0)
        if margin > header:  # data shifted compared with the header (labels may be right-aligned)
            mismatch.append(f"{col} ({margin} vs {header})")
        short = 0
        for r in result.rows:
            v = r.get(col)
            if v is None:
                continue
            if not v.strip(" "):
                r[col] = ""
            elif v.startswith(" " * margin):
                r[col] = v[margin:]
            else:
                short += 1
        if short:
            result.warnings.append(f"{col}: {short} value(s) narrower than the layout margin (kept as is)")
    if mismatch:
        result.warnings.append(
            "layout margin measured on the data differs from the header for: " + ", ".join(mismatch)
        )


def _title_pairs(cells_lines: list[str]) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for text in cells_lines:
        m = _TITLE_RE.match(text)
        if m:
            pairs[m.group("label").strip()] = m.group("value").strip()
    return pairs


def _apply_title(result: ParseResult, pairs: dict[str, str]) -> None:
    for label, value in pairs.items():
        if _TABLE_LABEL_RE.match(label):
            result.table = value
        elif _COUNT_LABEL_RE.search(label):
            digits = re.sub(r"[^\d]", "", value)
            if digits:
                result.announced_count = int(digits)


# --------------------------------------------------------------------------- detection


def detect_usr02_format(lines: list[str]) -> str:
    """Guess the export format from the first title/header line found. Raises ``ParseError``."""
    head = [ln for ln in lines[:400] if not _is_blank(ln)][:60]
    if not head:
        raise ParseError("empty file")
    # SE16 and SE16N can be exported tab-delimited: same "Displayed Fields:" block as the
    # fixed-width SE16, but tab separators. Without this the tab header looks like an SE17-TSV one.
    se16_block = any(_SE16_BLOCK_RE.search(ln) for ln in head)
    for ln in head:
        if ln.lstrip(" ").startswith("|") and not _is_dash(ln):
            cells = _split_pipe(ln)
            m = _TITLE_RE.match(cells[0]) if len(cells) == 1 else None
            if m and _TABLE_LABEL_RE.match(m.group("label").strip()):
                return "se17"
            if looks_like_header(cells):
                return "se16n" if resolve_header(cells).by_label else "se16"
            continue
        if "\t" in ln:
            tokens = ln.split("\t")
            values = [t.strip(" ") for t in tokens if t.strip(" ")]
            if (values and _TABLE_LABEL_RE.match(values[0])) or looks_like_header(tokens):
                return "se16-tsv" if se16_block else "se17-tsv"
        for delim in (";", ","):
            if delim in ln and looks_like_header([c.strip('"') for c in ln.split(delim)]):
                return "csv"
    raise ParseError("unknown USR02 export format (use --format to force one)")


def parse_usr02(tf: TextFile, fmt: str = "auto", expected_table: str = "USR02") -> ParseResult:
    lines = tf.lines
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        fmt = detect_usr02_format(lines)
    if fmt not in USR02_FORMATS:
        raise ParseError(f"unsupported format {fmt!r} (expected one of: auto, {', '.join(USR02_FORMATS)})")
    if fmt in ("se16", "se16n"):
        result = _parse_pipe_single_line(lines, fmt)
    elif fmt == "se17":
        result = _parse_se17_pipe(lines)
    elif fmt == "se16-tsv":
        result = _parse_se16_tsv(lines)
    elif fmt == "se17-tsv":
        result = _parse_se17_tsv(lines)
    else:
        result = _parse_csv(tf.text, lines)
    if result.table and result.table.upper() != expected_table.upper():
        result.warnings.append(f"Table name in header is {result.table!r}, expected {expected_table}")
    _apply_margins(result)
    if result.repaired:
        result.warnings.append(
            f"{result.repaired} record(s) repaired (column separator or line feed inside a value)"
        )
    if result.unknown_columns:
        result.warnings.append(
            "Unmapped header cells ignored: " + ", ".join(repr(c) for c in result.unknown_columns)
        )
    if "BNAME" not in result.columns and result.rows:
        raise ParseError("no BNAME column found")
    return result


# --------------------------------------------------------------------------- SE16 / SE16N


def _pipe_row_complete(text: str, width: int) -> bool:
    return text.rstrip(" ").endswith("|") and len(_split_pipe(text)) >= width


def _parse_pipe_single_line(lines: list[str], fmt: str) -> ParseResult:
    result = ParseResult(format=fmt, rows=[])
    header_idx = None
    header_cells: list[str] = []
    for i, line in enumerate(lines[:400]):
        if line.lstrip(" ").startswith("|") and not _is_dash(line):
            cells = _split_pipe(line)
            if looks_like_header(cells):
                header_idx, header_cells = i, cells
                break
    if header_idx is None:
        raise ParseError("no USR02 header line found (expected a line with BNAME)")
    for line in lines[:header_idx]:
        if ":" in line and _COUNT_LABEL_RE.search(line.split(":", 1)[0]):
            digits = re.sub(r"[^\d]", "", line.split(":", 1)[1])
            if digits:
                result.announced_count = int(digits)
        if line.strip().lower().startswith(("table:", "tabelle:")):
            result.table = line.split(":", 1)[1].strip()
    res = resolve_header(header_cells)
    result.unknown_columns = res.unknown
    result.header_leads = _leads(header_cells, res.columns)
    width = len(header_cells)
    stripped_header = [_clean(c) for c in header_cells]
    body = lines[header_idx + 1 :]
    i = 0
    while i < len(body):
        line, lineno = body[i], header_idx + 2 + i
        if _is_blank(line) or _is_dash(line) or not line.lstrip(" ").startswith("|"):
            i += 1
            continue
        text, used = line, 1
        if not _pipe_row_complete(line, width):  # line feed inside a value
            text, used = join_continuations(body, i, lambda c: _pipe_row_complete(c, width))
        i += used
        cells = _split_pipe(text)
        if [_clean(c) for c in cells] == stripped_header:
            continue  # header repeated on page break
        fitted = fit_cells(cells, res.columns, "|")
        if fitted is None:
            result.skipped += 1
            result.warnings.append(f"line {lineno}: {len(cells)} cells instead of {width}, skipped")
            continue
        result.repaired += used > 1 or len(cells) != width
        row = {name: _value(name, cell) for name, cell in zip(res.columns, fitted, strict=True) if name}
        if row.get("BNAME"):
            result.rows.append(row)
    return result


# --------------------------------------------------------------------------- SE17 (pipes)


def _segments(lines: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if _is_dash(line) or _is_blank(line):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(line)
    if current:
        segments.append(current)
    return segments


def _segment_cells(segment: list[str]) -> tuple[list[str], bool]:
    """Cells of a block, and whether a line feed inside a value was restored.

    The only legitimate multi-line cell is PWDSALTEDHASH, printed as a lone "|", the value, a
    lone "|": those lines are joined as is. Any other line break is a line feed inside a value.
    """
    text = segment[0]
    restored = False
    for prev, line in itertools.pairwise(segment):
        if prev.strip(" ") == "|" or line.strip(" ") == "|":
            text = text.rstrip(" ") + line.strip(" ")
        else:
            text += "\n" + line
            restored = True
    return _split_pipe(text), restored


def _parse_se17_pipe(lines: list[str]) -> ParseResult:
    result = ParseResult(format="se17", rows=[])
    segments = _segments(lines)
    idx = 0
    title_cells: list[str] = []
    while idx < len(segments) and not all_cells_known(_segment_cells(segments[idx])[0]):
        for line in segments[idx]:
            title_cells.extend(_split_pipe(line))
        idx += 1
    _apply_title(result, _title_pairs(title_cells))
    header_blocks: list[list[str]] = []
    while idx < len(segments) and all_cells_known(_segment_cells(segments[idx])[0]):
        header_blocks.append(_segment_cells(segments[idx])[0])
        idx += 1
    if not header_blocks:
        raise ParseError("SE17: no header block found")
    flat = [c for block in header_blocks for c in block]
    res = resolve_header(flat)
    result.unknown_columns = res.unknown
    result.header_leads = _leads(flat, res.columns)
    names_per_block: list[list[str | None]] = []
    pos = 0
    for block in header_blocks:
        names_per_block.append(res.columns[pos : pos + len(block)])
        pos += len(block)
    k = len(header_blocks)
    mandt_pos = names_per_block[0].index("MANDT") if "MANDT" in names_per_block[0] else None

    def record_start(cells: list[str]) -> list[str] | None:
        fitted = fit_cells(cells, names_per_block[0], "|")
        if fitted is None:
            return None
        if mandt_pos is not None and not re.fullmatch(r"\d{3}", _clean(fitted[mandt_pos])):
            return None
        return fitted

    data = [_segment_cells(seg) for seg in segments[idx:]]
    i = 0
    while i < len(data):
        first = record_start(data[i][0])
        if first is None:
            result.skipped += 1
            result.warnings.append(f"SE17: unexpected block #{i} ({len(data[i][0])} cells), resyncing")
            i += 1
            continue
        group: list[list[str]] = [first]
        repaired = data[i][1] or len(data[i][0]) != len(first)
        for j in range(1, k):
            if i + j >= len(data):
                break
            cells, restored = data[i + j]
            fitted = fit_cells(cells, names_per_block[j], "|")
            if fitted is None or record_start(cells) is not None:  # block missing: next record began
                break
            repaired = repaired or restored or len(cells) != len(fitted)
            group.append(fitted)
        if len(group) < k:
            result.skipped += 1
            result.warnings.append(f"SE17: incomplete record at block #{i}, skipped")
            i += len(group)
            continue
        row: dict[str, str] = {}
        for names, cells in zip(names_per_block, group, strict=True):
            for name, cell in zip(names, cells, strict=True):
                if name:
                    row[name] = _value(name, cell)
        result.repaired += repaired
        if row.get("BNAME"):
            result.rows.append(row)
        i += k
    return result


# --------------------------------------------------------------------------- SE17 (tabs)


def _parse_se16_tsv(lines: list[str]) -> ParseResult:
    """Tab-separated SE16/SE16N export: the SE16 list header block ('Table:' / 'Displayed Fields:'),
    then ONE tab-separated header row and one data row per record. Header and data tokens align by
    index (empty cells between fields are real columns); numeric fields keep their right-justified
    padding until ``_apply_margins`` strips the common margin, so a genuine leading space survives."""
    result = ParseResult(format="se16-tsv", rows=[])
    non_blank = [(n, ln) for n, ln in enumerate(lines, start=1) if not _is_blank(ln)]
    idx = 0
    title: dict[str, str] = {}
    while idx < len(non_blank):
        tokens = non_blank[idx][1].split("\t")
        if all_cells_known(tokens):
            break
        values = [t.strip(" ") for t in tokens if t.strip(" ")]
        if len(values) >= 2:
            title[values[0]] = " ".join(values[1:])
        idx += 1
    _apply_title(result, title)
    if idx >= len(non_blank):
        raise ParseError("SE16 (tabs): no header line found")
    header = non_blank[idx][1].split("\t")
    idx += 1
    res = resolve_header(header)
    result.unknown_columns = res.unknown
    result.header_leads = _leads(header, res.columns)
    names = res.columns
    width = len(names)
    mandt_pos = names.index("MANDT") if "MANDT" in names else None

    def is_start(toks: list[str]) -> bool:
        # A record starts with a 3-digit MANDT; trailing EMPTY fields are dropped by the export,
        # so a shorter row is a real record whose last columns are blank, not a broken line.
        return (
            mandt_pos is not None
            and len(toks) > mandt_pos
            and re.fullmatch(r"\d{3}", toks[mandt_pos].strip(" ")) is not None
        )

    texts = [ln for _, ln in non_blank]
    i = idx
    while i < len(non_blank):
        lineno, line = non_blank[i]
        tokens = line.split("\t")
        used = 1
        if len(tokens) <= width and is_start(tokens):
            fitted = tokens + [""] * (width - len(tokens))  # trailing empty fields were dropped
        elif len(tokens) > width:  # a value held an embedded TAB: fold the extras back in
            fitted = fit_padded_tokens(tokens, names)
        else:  # a line feed split the record: pull in continuation lines
            text, used = join_continuations(
                texts, i, lambda c: len(c.split("\t")) >= width or is_start(c.split("\t"))
            )
            tokens = text.split("\t")
            fitted = (
                tokens + [""] * (width - len(tokens))
                if len(tokens) <= width and is_start(tokens)
                else fit_padded_tokens(tokens, names)
            )
        i += used
        if fitted is None:
            result.skipped += 1
            result.warnings.append(f"line {lineno}: {len(tokens)} tab fields match no column layout, skipped")
            continue
        # A row shorter than the header is the export dropping trailing EMPTY fields, not a repair;
        # only a line-feed join (used > 1) or an embedded TAB (more tokens than columns) is.
        result.repaired += used > 1 or len(tokens) > width
        row: dict[str, str] = {}
        for name, tok in zip(names, fitted, strict=True):
            if name:
                row[name] = _value(name, tok)
        if row.get("BNAME"):
            result.rows.append(row)
    return result


def _parse_se17_tsv(lines: list[str]) -> ParseResult:
    """Tab-separated SE17 export: tabs are padding, but each column always yields the same number
    of tab-separated tokens, so header and data tokens align by index within a block."""
    result = ParseResult(format="se17-tsv", rows=[])
    non_blank = [(n, ln) for n, ln in enumerate(lines, start=1) if not _is_blank(ln)]
    idx = 0
    title: dict[str, str] = {}
    while idx < len(non_blank):
        tokens = non_blank[idx][1].split("\t")
        if all_cells_known(tokens):
            break
        values = [t.strip(" ") for t in tokens if t.strip(" ")]
        if len(values) >= 2:
            title[values[0]] = " ".join(values[1:])
        idx += 1
    _apply_title(result, title)
    headers: list[list[str]] = []
    while idx < len(non_blank) and all_cells_known(non_blank[idx][1].split("\t")):
        headers.append(non_blank[idx][1].split("\t"))
        idx += 1
    if not headers:
        raise ParseError("SE17 (tabs): no header line found")
    flat = [c for h in headers for c in h]
    res = resolve_header(flat)
    result.unknown_columns = res.unknown
    result.header_leads = _leads(flat, res.columns)
    names_per_block: list[list[str | None]] = []
    pos = 0
    for h in headers:
        names_per_block.append(res.columns[pos : pos + len(h)])
        pos += len(h)
    sigs = [len(h) for h in headers]
    k = len(headers)
    free_text = [any(n in ("BNAME", "ANAME", "CLASS", "ACCNT", "SECURITY_POLICY", "APPROVER_NAME")
                     for n in names) for names in names_per_block]  # fmt: skip
    mandt_pos = names_per_block[0].index("MANDT") if "MANDT" in names_per_block[0] else None

    def looks_like_start(tokens: list[str]) -> bool:
        return (
            mandt_pos is not None
            and len(tokens) > mandt_pos
            and bool(re.fullmatch(r"\d{3}", tokens[mandt_pos].strip(" ")))
        )

    def pick_block(tokens: list[str], expected: int) -> int | None:
        candidates = [*range(expected, k), 0] if expected else [0]
        if expected not in (1, 2) and looks_like_start(tokens) and len(tokens) >= sigs[0]:
            return 0
        for b in candidates:
            if len(tokens) == sigs[b]:
                return b
        wider = [b for b in candidates if free_text[b] and len(tokens) > sigs[b]]
        return min(wider, key=lambda b: len(tokens) - sigs[b]) if wider else None

    texts = [ln for _, ln in non_blank]
    current: dict[str, str] = {}
    expected = 0
    i = idx
    while i < len(non_blank):
        lineno, line = non_blank[i]
        tokens = line.split("\t")
        used = 1
        block = pick_block(tokens, expected)
        starts = expected not in (1, 2) and looks_like_start(tokens)
        if block is None or (starts and len(tokens) < sigs[0]):  # line feed inside a value
            text, used = join_continuations(
                texts, i, lambda c, e=expected: pick_block(c.split("\t"), e) is not None
            )
            tokens = text.split("\t")
            block = pick_block(tokens, expected) if used > 1 else None
        i += used
        fitted = fit_padded_tokens(tokens, names_per_block[block]) if block is not None else None
        if block is None or fitted is None:
            result.skipped += 1
            result.warnings.append(f"line {lineno}: {len(tokens)} tab fields match no header block, skipped")
            continue
        if block == 0 and current:
            if current.get("BNAME"):
                result.rows.append(current)
            current = {}
        names = names_per_block[block]
        result.repaired += (
            used > 1
            or len(tokens) != sigs[block]
            or any("\t" in fitted[n] for n, name in enumerate(names) if name)
        )
        for name, tok in zip(names, fitted, strict=True):
            if name:
                current[name] = _value(name, tok)
        expected = block + 1 if block + 1 < k else 0
    if current.get("BNAME"):
        result.rows.append(current)
    return result


# --------------------------------------------------------------------------- CSV


def _csv_records(text: str, delim: str) -> list[list[str]]:
    """Minimal CSV reader: quotes are honoured, records end on LF only (a CR or any control
    character inside an unquoted value is data). Never raises."""
    crlf = text.count("\r\n") * 2 > text.count("\n")
    records: list[list[str]] = []
    row: list[str] = []
    buf: list[str] = []
    quoted = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if quoted:
            if c == '"':
                if i + 1 < n and text[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                quoted = False
            else:
                buf.append(c)
            i += 1
            continue
        if c == '"' and not buf:
            quoted = True
        elif c == delim:
            row.append("".join(buf))
            buf = []
        elif c == "\n":
            value = "".join(buf)
            row.append(value[:-1] if crlf and value.endswith("\r") else value)
            records.append(row)
            row, buf = [], []
        else:
            buf.append(c)
        i += 1
    if buf or row:
        row.append("".join(buf))
        records.append(row)
    return records


def _parse_csv(text: str, lines: list[str]) -> ParseResult:
    result = ParseResult(format="csv", rows=[])
    sample = [ln for ln in lines[:50] if ln.strip()]
    delim = ";" if sum(ln.count(";") for ln in sample) >= sum(ln.count(",") for ln in sample) else ","
    rows = _csv_records(text, delim)
    header_idx = next((i for i, r in enumerate(rows[:200]) if looks_like_header(r)), None)
    if header_idx is None:
        raise ParseError("CSV: no header row with a BNAME column found")
    res = resolve_header(rows[header_idx])
    result.unknown_columns = res.unknown
    result.header_leads = _leads(rows[header_idx], res.columns)
    width = len(rows[header_idx])
    i = header_idx + 1
    while i < len(rows):
        r, n, used = rows[i], i + 1, 1
        while len(r) < width and i + used < len(rows) and used < 6:  # unquoted line feed in a value
            nxt = rows[i + used]
            r = [*r[:-1], r[-1] + "\n" + nxt[0], *nxt[1:]]
            used += 1
        if len(r) < width:
            r, used = rows[i], 1
        i += used
        if not any(c.strip() for c in r):
            continue
        fitted = fit_cells(r, res.columns, delim)
        if fitted is None:
            result.skipped += 1
            result.warnings.append(f"row {n}: {len(r)} fields instead of {width}, skipped")
            continue
        result.repaired += used > 1 or len(r) != width
        row = {name: _value(name, c) for name, c in zip(res.columns, fitted, strict=True) if name}
        if row.get("BNAME"):
            result.rows.append(row)
    return result
