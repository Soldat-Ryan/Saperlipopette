import synth

from saperlipopette import names
from saperlipopette.parsers import parse_usr02
from saperlipopette.textio import read_text_file

CYRILLIC_A = "А"


def test_name_flags():
    assert names.name_flags("ADMIN") == []
    assert names.name_flags("J.DOE_01") == []
    assert names.name_flags(" ADMIN") == [names.LEADING_SPACE]
    assert names.name_flags("AD MIN") == [names.INNER_SPACE]
    assert names.name_flags("ADMIN ") == [names.UNICODE_SPACE, names.NON_ASCII]
    assert names.name_flags("ADM​IN") == [names.INVISIBLE, names.NON_ASCII]
    assert names.name_flags("admin") == [names.LOWERCASE]
    assert names.name_flags(CYRILLIC_A + "DMIN") == [names.NON_ASCII, names.HOMOGLYPH]
    assert names.CONTROL in names.name_flags("AD\x1cMIN")


def test_lookalike_groups():
    group = ["ADMIN", " ADMIN", CYRILLIC_A + "DMIN", "ADM​IN", "admin", "ADMIN "]
    found = names.lookalike_groups([*group, "OTHER", "ADMIN2"])
    assert len(found) == 1
    assert found[0][0] == "ADMIN"  # the "clean" name first
    assert set(found[0]) == set(group)
    assert names.lookalike_index(["DDIC", " DDIC", "SAP*"]) == {"DDIC": [" DDIC"], " DDIC": ["DDIC"]}


def test_margin_measured_on_data_not_only_header(tmp_path):
    """Header without margin but every value shifted by one space: the margin is the data's."""
    rows = synth.copy_dataset()
    text = synth.write_se16(rows)
    lines = text.split("\n")
    out = []
    for ln in lines:
        if ln.startswith("| |100") or ln.startswith("| |200"):
            cells = ln.split("|")
            cells[3] = " " + cells[3]  # BNAME cell
            ln = "|".join(cells)
        out.append(ln)
    p = tmp_path / "shifted.txt"
    p.write_text("\n".join(out), encoding="utf-8")
    res = parse_usr02(read_text_file(p))
    got = [r["BNAME"] for r in res.rows]
    assert "DDIC" in got and " DDIC" in got  # the look-alike keeps its own leading space
    assert any("differs from the header for: BNAME (1 vs 0)" in w for w in res.warnings)
