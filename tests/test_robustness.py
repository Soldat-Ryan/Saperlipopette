"""Fuzzing: garbage account names must never break parsing, in any format.

Observed in real exports: NUL, CR, TAB, VT, FF, FS..., the column separator, a leading space
(look-alike account) and possibly line feeds inside BNAME. Every generated name must come back
byte for byte, and every other value unchanged.
"""

import csv
import io
import random

import pytest
import synth

from saperlipopette.parsers import parse_usr02
from saperlipopette.records import normalize_rows
from saperlipopette.textio import read_text_file

ALPHABET = [chr(c) for c in range(0, 32) if c != 10] + list("|;\t-,{}AZé  ") + ["\x7f", "\x85", "\u2028"]
NOT_BLANK = set(" \r\t-|")
GARBAGE_ROW = 14  # index of the garbage account in synth.dataset()


def garbage_name(rng: random.Random, quotes: bool = True) -> str:
    alphabet = ALPHABET + (['"'] if quotes else [])
    while True:
        name = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
        if rng.random() < 0.4 and len(name) >= 2:
            k = rng.randint(1, len(name) - 1)
            name = name[:k] + "\n" + name[k:]
        pieces = name.split("\n")
        # a piece made only of blanks/dashes would be a separator line: not a realistic record
        # trailing spaces are padding for SAP (not significant); leading spaces ARE significant
        if name.endswith(("\t", " ")) or any(set(p) <= NOT_BLANK for p in pieces):
            continue
        if not quotes and name.startswith('"'):
            continue
        return name


def write_csv_unquoted(rows):
    out = [";".join(synth.TECH)] + [";".join(r[c] for c in synth.TECH) for r in rows]
    return "\n".join(out) + "\n"


def write_csv_quoted(rows):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(synth.TECH)
    for r in rows:
        w.writerow([r[c] for c in synth.TECH])
    return buf.getvalue()


WRITERS = {
    "se16": synth.write_se16,
    "se16n": synth.write_se16n,
    "se17": synth.write_se17,
    "se17-tsv": synth.write_se17_tsv,
    "csv-quoted": write_csv_quoted,
    "csv-unquoted": write_csv_unquoted,
}


@pytest.mark.parametrize("fmt", list(WRITERS))
def test_garbage_names_never_break_parsing(tmp_path, fmt):
    rng = random.Random(f"saperlipopette-{fmt}")
    for _ in range(150):
        rows = synth.copy_dataset()
        name = garbage_name(rng, quotes=fmt != "csv-unquoted")
        rows[GARBAGE_ROW]["BNAME"] = name
        if fmt == "se16n":
            rows = [r for r in rows if r["MANDT"] == "100"]
        path = tmp_path / "f.txt"
        path.write_bytes(WRITERS[fmt](rows).encode("utf-8"))
        res = parse_usr02(read_text_file(path))
        got, _ = normalize_rows(res.rows, mandt_override="100" if fmt == "se16n" else None)
        truth, _ = normalize_rows(rows)
        assert [r.fields for r in got] == [r.fields for r in truth], f"{fmt}: {name!r}"
        assert res.skipped == 0, f"{fmt}: {name!r}"
