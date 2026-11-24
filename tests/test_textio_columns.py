import codecs

from saperlipopette.columns import resolve_header
from saperlipopette.textio import decode_bytes, printable, split_lines


def test_decode_boms_and_fallbacks():
    assert decode_bytes(codecs.BOM_UTF8 + "é".encode()) == ("é", "utf-8-sig", 0)
    assert decode_bytes("ab".encode("utf-16")) == ("ab", "utf-16", 0)
    assert decode_bytes("é".encode()) == ("é", "utf-8", 0)
    assert decode_bytes("é€".encode("cp1252")) == ("é€", "cp1252", 0)
    assert decode_bytes(b"\x81\xe9")[1] == "latin-1"  # 0x81 undefined in cp1252


def test_utf8_file_with_a_few_broken_bytes_stays_utf8():
    raw = "Données entrées synthét. ".encode() * 3 + b"BAD\xff\xfeNAME"
    text, enc, errors = decode_bytes(raw)
    assert (enc, errors) == ("utf-8", 2)  # \xff and \xfe
    assert "Données" in text and "BAD\\xff\\xfeNAME" in text
    text, enc, errors = decode_bytes(codecs.BOM_UTF8 + b"A\xffB")
    assert (text, enc, errors) == ("A\\xffB", "utf-8-sig", 1)
    # a genuine cp1252 file (accents only, no valid UTF-8 sequence) is not taken for UTF-8
    assert decode_bytes("Données entrées".encode("cp1252"))[1] == "cp1252"


def test_split_lines_keeps_control_chars_inside_records():
    text = "a\x1cb\rc\x0bd\x0ce\r\nnext\r\n"
    assert split_lines(text) == ["a\x1cb\rc\x0bd\x0ce", "next", ""]
    # LF file: a CR ending a value is data, not a line ending
    assert split_lines("x\r\ny\nz\n") == ["x\r", "y", "z", ""]


def test_printable_escapes():
    assert printable("A\x00B\r") == "A\\x00B\\x0d"


def test_resolve_technical_and_truncated_names():
    res = resolve_header(["", "MANDT", "bname", "PWDST", "RESER", "PWDLOCKDAT", "ZBVMA", "weird"])
    assert res.columns == [None, "MANDT", "BNAME", "PWDSTATE", "RESERVED", "PWDLOCKDATE", "ZBVMASTER", None]
    assert res.unknown == ["weird"]
    assert not res.by_label


def test_resolve_duplicate_labels_in_column_order():
    cells = ["User Name", "Initial Password", "Logon", "Logon", "Initial Password", "Password", "Code vers.",
             "Initial Password", "Password", "Code vers.", "Code Vers.", "Password"]  # fmt: skip
    res = resolve_header(cells)
    assert res.columns == ["BNAME", "BCODE", "TRDAT", "LTIME", "OCOD1", "BCDA1", "CODV1", "OCOD2", "BCDA2",
                           "CODV2", "CODV3", "BCDA3"]  # fmt: skip
    assert res.by_label


def test_resolve_accents_and_case():
    assert resolve_header(["Créé le", "NOM UTILISATEUR"]).columns == ["ERDAT", "BNAME"]
