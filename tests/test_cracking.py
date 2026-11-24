import pytest

from saperlipopette import cracking
from saperlipopette.cracking import Tool
from saperlipopette.hashes import Kind


@pytest.mark.parametrize(
    ("kind", "variant", "hc", "john"),
    [
        (Kind.BCODE, "B", "7700", "sapb"),
        (Kind.BCODE, "A", "7700", "sapb"),
        (Kind.PASSCODE, "F", "7800", "sapg"),
        (Kind.PWDSALTEDHASH, "x-issha-1024", "10300", "saph"),
        (Kind.PWDSALTEDHASH, "x-issha512-15000", "35000", "saph"),
    ],
)
def test_mode_for(kind, variant, hc, john):
    m = cracking.mode_for(kind, variant)
    assert (m.hashcat, m.john) == (hc, john)


def test_salt_safety():
    assert cracking.salt_is_safe("J_DOE.01")
    assert not cracking.salt_is_safe(" ADMIN")  # leading space
    assert not cracking.salt_is_safe("AD MIN")  # inner space
    assert not cracking.salt_is_safe("PAY$ROLL")  # $ breaks the separator
    assert not cracking.salt_is_safe("A:B")  # : breaks the potfile
    assert not cracking.salt_is_safe("CRÉÉ")  # non-ASCII: code-page mismatch


def test_hash_line():
    assert cracking.hash_line(Tool.HASHCAT, Kind.BCODE, "DDIC", "AB" * 8) == "DDIC$" + "AB" * 8
    assert cracking.hash_line(Tool.JOHN, Kind.BCODE, "DDIC", "AB" * 8) == "DDIC".ljust(40) + "$" + "AB" * 8
    # PWDSALTEDHASH: salt embedded, name irrelevant, even a weird name is fine
    assert (
        cracking.hash_line(Tool.HASHCAT, Kind.PWDSALTEDHASH, " weird", "{x-issha, 1024}Z")
        == "{x-issha, 1024}Z"
    )
    assert cracking.hash_line(Tool.HASHCAT, Kind.BCODE, " weird", "AB" * 8) is None


def test_hex_token_and_wordlist():
    assert cracking.decode_hex_token("plain") == ("plain", "utf-8")
    assert cracking.decode_hex_token("$HEX[4142]") == ("AB", "utf-8")
    pw, enc = cracking.decode_hex_token("$HEX[c3a9]")  # é in UTF-8
    assert (pw, enc) == ("é", "utf-8")
    pw, enc = cracking.decode_hex_token("$HEX[ff]")  # invalid UTF-8 byte
    assert enc == "latin-1" and cracking.password_bytes(pw, enc) == b"\xff"
    # a password with a newline is written back as $HEX so the wordlist stays line-based
    assert cracking.wordlist_token("a\nb", "utf-8") == "$HEX[610a62]"
    assert cracking.wordlist_token("Secret1!", "utf-8") == "Secret1!"


@pytest.mark.parametrize(
    ("line", "hash_value", "password"),
    [
        ("DDIC$0123456789ABCDEF:Secret1!", "0123456789ABCDEF", "Secret1!"),
        ("0123456789abcdef:pw", "0123456789ABCDEF", "pw"),
        ("{x-issha, 1024}AbC=:p:w", "{x-issha, 1024}AbC=", "p:w"),
        ("$sapb$DDIC$0123456789ABCDEF:pass", "0123456789ABCDEF", "pass"),
        ("$saph${x-issha, 1024}XY=:pw", "{x-issha, 1024}XY=", "pw"),
        ("$HEX[4142]$" + "A" * 40 + ":pw", "A" * 40, "pw"),
    ],
)
def test_parse_potline(line, hash_value, password):
    pot = cracking.parse_potline(line)
    assert pot is not None
    assert (pot.hash_value, pot.password) == (hash_value, password)


def test_parse_potline_rejects_junk():
    assert cracking.parse_potline("not a hash line") is None
    assert cracking.parse_potline("") is None
    assert cracking.parse_potline("random:text") is None


def test_detect_potfile_tool():
    assert cracking.detect_potfile_tool(["$sapb$USER$ABCD:pw"]) == "john"
    assert cracking.detect_potfile_tool(["{x-issha, 1024}ZZ:pw"]) == "hashcat/john"
    assert cracking.detect_potfile_tool(["DDIC$" + "A" * 16 + ":pw"]) == "hashcat/john"
    assert cracking.detect_potfile_tool(["garbage", "$NT$abc:pw"]) == "unknown"
