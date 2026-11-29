import pytest
import synth

from saperlipopette import importer, queries
from saperlipopette.anomalies import field_anomalies
from saperlipopette.parsers import parse_usr02
from saperlipopette.records import normalize_rows
from saperlipopette.textio import read_text_file

CLEAN = {"MANDT": "100", "BNAME": "X", "CODVN": "H", "USTYP": "A", "UFLAG": "64", "GLTGV": "01.01.2020",
         "PWDSALTEDHASH": synth.fake_issha1024("X"), "BCODE": "0" * 16, "LTIME": "10:11:12"}  # fmt: skip


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, []),
        ({"CODVN": " H"}, ["CODVN: leading space"]),
        ({"PWDLGNDATE": "  .  ."}, []),  # SAP rendering of a blank date
        ({"PWDLGNDATE": " 01.02.2024"}, ["PWDLGNDATE: leading space"]),
        ({"CODVN": "Z"}, ["CODVN: unknown code version 'Z'"]),
        ({"USTYP": "V"}, ["USTYP: unknown user type 'V'"]),
        ({"UFLAG": "65"}, ["UFLAG: inconsistent lock value (65)"]),
        ({"UFLAG": "2"}, ["UFLAG: unknown lock bits (2)"]),
        ({"MANDT": "1O0"}, ["MANDT: invalid value"]),
        ({"GLTGV": "32.13.2020"}, ["GLTGV: invalid value"]),
        ({"BCODE": "XYZ"}, ["BCODE: invalid value"]),
        ({"CLASS": "GR\x00P"}, ["CLASS: control chars"]),
        ({"ACCNT": "A\u200bB"}, ["ACCNT: invisible chars"]),
        ({"ANAME": " CREATOR"}, ["ANAME: leading space"]),
        ({"PWDSALTEDHASH": "{x-issha, 1024}not-base64!"}, ["PWDSALTEDHASH: malformed"]),
        ({"PWDSALTEDHASH": "garbage"}, ["PWDSALTEDHASH: invalid value", "PWDSALTEDHASH: malformed"]),
    ],
)
def test_field_anomalies(change, expected):
    assert field_anomalies({**CLEAN, **change}) == expected


def test_inverted_validity():
    recs, _ = normalize_rows([{**CLEAN, "GLTGV": "01.01.2025", "GLTGB": "01.01.2024"}])
    assert recs[0].anomalies == ["GLTGV: after GLTGB (never valid)"]


@pytest.mark.parametrize("fmt", ["se16", "se16n", "se17", "se17-tsv", "csv"])
def test_field_values_keep_meaningful_spaces_in_every_format(fixtures, fmt):
    recs, _ = normalize_rows(parse_usr02(read_text_file(fixtures[fmt])).rows)
    by = {r.bname: r for r in recs if r.mandt in ("100", "")}
    ref = by["REFUSR"]
    assert ref.fields["CLASS"] == " HIDDEN" and ref.fields["ANAME"] == " CREATOR"
    assert ref.anomalies == ["ANAME: leading space", "CLASS: leading space"]
    fut = by["FUTURE"]
    assert fut.fields["CODVN"] == "H"  # interpreted leniently
    assert fut.anomalies == ["CODVN: leading space"]  # but reported
    assert not by["DDIC"].anomalies


def test_anomalies_stored_and_filtered(conn, fixtures):
    plans = importer.prepare_usr02_import(conn, fixtures["se17"], "SYN")
    assert plans[0].anomalies == {
        "ANAME: leading space": 1,
        "CLASS: leading space": 1,
        "CODVN: leading space": 1,
    }
    for p in plans:
        importer.apply_import(conn, p)
    users = queries.load_users(conn, "SYN", "100")
    flagged = {u.bname for u in queries.filter_users(users, anomalies=True)}
    assert flagged == {"REFUSR", "FUTURE", " DDIC", "DDIC", synth.GARBAGE}
    names = {u.bname for u in queries.filter_users(users, suspicious_names=True)}
    assert names == {" DDIC", "DDIC", synth.GARBAGE}
    first = queries.filter_users(users)[0]
    assert first.lookalike_of  # look-alikes are listed first
    s = queries.compute_stats(conn, "SYN", "100")[0]
    assert (s.lookalikes, s.with_anomalies) == (2, 2)
    assert s.anomalies["CODVN: leading space"] == 1
