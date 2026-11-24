import pytest
import synth

from saperlipopette.parsers import ParseError, detect_usr02_format, parse_usr02
from saperlipopette.records import normalize_rows, parse_date
from saperlipopette.textio import read_text_file


@pytest.mark.parametrize("fmt", ["se16", "se16n", "se17", "se16-tsv", "se17-tsv", "csv"])
def test_detection(fixtures, fmt):
    assert detect_usr02_format(read_text_file(fixtures[fmt]).lines) == fmt


@pytest.mark.parametrize("fmt", ["se16", "se17", "se16-tsv", "se17-tsv", "csv"])
def test_all_formats_give_the_same_records(fixtures, fmt):
    ref, _ = normalize_rows(parse_usr02(read_text_file(fixtures["se16"])).rows)
    got, _ = normalize_rows(parse_usr02(read_text_file(fixtures[fmt])).rows)
    assert len(got) == len(synth.dataset()) == 18
    assert [r.fields for r in got] == [r.fields for r in ref]


def test_se16n_matches_se16_once_client_is_known(fixtures):
    ref, _ = normalize_rows(parse_usr02(read_text_file(fixtures["se16"])).rows)
    got, _ = normalize_rows(parse_usr02(read_text_file(fixtures["se16n"])).rows, mandt_override="100")
    ref100 = [r for r in ref if r.mandt == "100"]
    assert [r.fingerprint() for r in got] == [r.fingerprint() for r in ref100]


@pytest.mark.parametrize("fmt", ["se16", "se16n", "se17", "se16-tsv", "se17-tsv", "csv"])
def test_garbage_account_name_is_preserved(fixtures, fmt):
    rows = parse_usr02(read_text_file(fixtures[fmt])).rows
    assert synth.GARBAGE in {r["BNAME"] for r in rows}


def test_se17_announced_count(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text(synth.write_se17(synth.dataset(), announced=99), encoding="utf-8")
    res = parse_usr02(read_text_file(p))
    assert res.announced_count == 99
    assert res.table == "USR02"
    assert len(res.rows) == 18


def test_se17_empty_salted_hash_block(fixtures):
    rows = {r["BNAME"]: r for r in parse_usr02(read_text_file(fixtures["se17"])).rows}
    assert rows["EMPTYHASH"]["PWDSALTEDHASH"] == ""
    assert rows["DDIC"]["PWDSALTEDHASH"].startswith("{x-issha, 1024}")


def test_se16n_values_normalized(fixtures):
    recs, _ = normalize_rows(parse_usr02(read_text_file(fixtures["se16n"])).rows)
    by = {r.bname: r for r in recs}
    assert by["TMSADM"].fields["USTYP"] == "C"
    assert by["DDIC"].fields["GLTGV"] is None
    assert by["EXPIRED"].fields["GLTGB"] == "2020-01-01"
    assert all(r.mandt == "" for r in recs)


def test_format_forced_and_errors(tmp_path, fixtures):
    with pytest.raises(ParseError):
        parse_usr02(read_text_file(fixtures["se16"]), "nope")
    empty = tmp_path / "empty.txt"
    empty.write_text("\n\n")
    with pytest.raises(ParseError):
        parse_usr02(read_text_file(empty))
    assert parse_usr02(read_text_file(fixtures["se17"]), "SE17").format == "se17"


def test_repeated_header_lines_are_ignored(tmp_path):
    text = synth.write_se16(synth.dataset())
    lines = text.split("\n")
    text = "\n".join([*lines[:8], lines[3], *lines[8:]])  # header repeated (page break)
    p = tmp_path / "x.txt"
    p.write_text(text, encoding="utf-8")
    assert len(parse_usr02(read_text_file(p)).rows) == 18


def test_dates():
    assert parse_date("00.00.0000") is None
    assert parse_date("") is None
    assert parse_date("31.12.9999").isoformat() == "9999-12-31"
    assert parse_date("2024-03-01").isoformat() == "2024-03-01"
    assert parse_date("03/01/2024", "mdy").isoformat() == "2024-03-01"
    assert parse_date("03/01/2024", "dmy").isoformat() == "2024-01-03"
    assert parse_date("03-01-2024").isoformat() == "2024-03-01"
    with pytest.raises(ValueError):
        parse_date("32.13.2024")


def test_slash_order_detection():
    rows = [{"BNAME": "A", "GLTGB": "12/31/2024"}, {"BNAME": "B", "GLTGB": "01/02/2024"}]
    recs, rep = normalize_rows(rows)
    assert rep.slash_order == "mdy"
    assert recs[1].fields["GLTGB"] == "2024-01-02"


@pytest.mark.parametrize(
    ("fmt", "merged"), [("se16", 1), ("se16n", 1), ("se17", 1), ("se16-tsv", 1), ("se17-tsv", 1), ("csv", 0)]
)
def test_separator_inside_account_name_is_counted(fixtures, fmt, merged):
    res = parse_usr02(read_text_file(fixtures[fmt]))
    assert res.repaired == merged
    assert res.skipped == 0


def test_a_broken_record_never_aborts_normalization():
    recs, rep = normalize_rows([{"BNAME": "OK"}, {"BNAME": "KO", "PWDSALTEDHASH": None}])  # type: ignore[dict-item]
    assert [r.bname for r in recs] == ["OK"]
    assert any("could not be normalized" in w for w in rep.warnings)


@pytest.mark.parametrize("fmt", ["se16", "se16n", "se17", "se16-tsv", "se17-tsv", "csv"])
def test_leading_space_in_account_name_is_significant(fixtures, fmt):
    names = [r["BNAME"] for r in parse_usr02(read_text_file(fixtures[fmt])).rows]
    assert " DDIC" in names and "DDIC" in names


def test_se16_tsv_drops_trailing_empty_fields(tmp_path):
    """SAP's tab-delimited SE16 omits the tab for trailing EMPTY fields, so a data row is shorter
    than the header. The row must still parse (columns right-padded), not be merged or skipped."""
    header = "\t".join(["", "MANDT", "BNAME", "CODVN", "USTYP", "CLASS", "SECURITY_POLICY"])
    # DDIC row keeps all columns; GUEST row drops the two trailing empty ones (CLASS, SECURITY_POLICY).
    full = "\t".join(["", "100", "DDIC", "I", "A", "SUPER", ""])
    short = "\t".join(["", "100", "GUEST", "H", "A"])
    text = (
        "﻿Table:\t\t\tUSR02\nDisplayed Fields:\t\t 6\tof\t 6\tFixed Columns:\t 2\n\n"
        + "\n".join([header, full, short])
        + "\n"
    )
    p = tmp_path / "se16_tabs_short.txt"
    p.write_text(text, encoding="utf-8")
    res = parse_usr02(read_text_file(p))
    assert res.format == "se16-tsv"
    assert res.skipped == 0 and res.repaired == 0  # a dropped trailing field is not a repair
    by_name = {r["BNAME"]: r for r in res.rows}
    assert set(by_name) == {"DDIC", "GUEST"}
    assert by_name["GUEST"]["USTYP"] == "A" and by_name["GUEST"].get("CLASS", "") == ""
