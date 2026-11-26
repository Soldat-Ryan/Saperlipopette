"""Offline default-password detection (feature: PWDSALTEDHASH checked without cracking)."""

import base64
import hashlib

import synth

from saperlipopette import db, importer
from saperlipopette.defaults import matched_default
from saperlipopette.findings import compute_findings
from saperlipopette.sapcrypt import bcode_matches, is_salted_hash, issha_matches, passcode_matches

# Public known-answer vectors (saptechnicalguru.com / hashcat). These pin the exact constructions;
# if an algorithm drifts, these break first.
VECTORS = [
    ("{x-issha, 1024}riqL3PXHJMOKkofOv1I4ObteIEGKw/OMny0U8MzMZ04=", "We1come1!"),
    ("{x-issha, 1024}AxErKhue0RAUveCTBgpAiJIaSDWGKdjpooiDSn5sTtg=", "Welc0me1!"),
]
# iSSHA-512 public vector (SAP CODVN H {x-isSHA512}); password is "testtest".
VECTOR_512 = (
    "{x-isSHA512, 15000}lbaY7cwziH2rPfBdr9T3mZKT/DMXstwSzT1mXNipjYxqoIXfmKBIrcfSNkwq/"
    "S5DbqtrDCKX7iOnzPhnIyXRitydEZPrB/BseZ799wYL2O0=",
    "testtest",
)
# PASSCODE (CODVN F/G) golden values. The algorithm was validated in-session against a real lab
# SAPCPIC/ADMIN vector; these golden pairs lock it for regression (computed, not real accounts).
PASSCODE_GOLDEN = [
    ("760293CCD7AC111298A7AC70D3304242E442320F", "EARLYWATCH", "SUPPORT"),
    ("CD2F0DB0D6AACED78F1ABABFFD59E1912E4FD2BA", "TESTU", "Secr3t!"),
]


def issha1(password: str, salt: bytes = b"saltylab1234", iterations: int = 1024) -> str:
    """Build an {x-issha, N} hash with the pinned construction (for crafting test accounts)."""
    pw = password.encode()
    h = hashlib.sha1(pw + salt).digest()
    for _ in range(iterations - 1):
        h = hashlib.sha1(pw + h).digest()
    return f"{{x-issha, {iterations}}}{base64.b64encode(h + salt).decode()}"


def test_issha1_known_answer_vectors():
    for h, pw in VECTORS:
        assert issha_matches(pw, h)
        assert not issha_matches(pw + "x", h)
        assert not issha_matches(pw.lower(), h)  # case-sensitive


def test_issha512_known_answer_vector():
    h, pw = VECTOR_512
    assert is_salted_hash(h)
    assert issha_matches(pw, h)
    assert not issha_matches("TestTest", h)


def test_bcode_known_answer_vector():
    # Public vector (John the Ripper dev list): user 12850413, password 46813230.
    assert bcode_matches("46813230", "12850413", "1470EF2F683C956D")
    assert not bcode_matches("46813231", "12850413", "1470EF2F683C956D")
    # BCODE is case-insensitive on the password (SAP transtable maps a-z == A-Z).
    assert bcode_matches("46813230", "12850413", "1470ef2f683c956d")  # stored hex case-insensitive
    assert not bcode_matches("46813230", "12850413", "0" * 16)


def test_passcode_golden_vectors():
    for want, user, pw in PASSCODE_GOLDEN:
        assert passcode_matches(pw, user, want)
        assert not passcode_matches(pw + "x", user, want)
        assert not passcode_matches(pw, "OTHERUSER", want)  # username is the salt
    # case-sensitive password
    want, user, pw = PASSCODE_GOLDEN[1]
    assert not passcode_matches(pw.lower(), user, want)


def test_roundtrip_matches_known_answer():
    # Our generator must agree with the real vectors' construction (same salt/iterations).
    h, pw = VECTORS[0]
    salt = base64.b64decode(h.split("}", 1)[1])[20:]
    assert issha1(pw, salt) == h


def test_is_salted_hash():
    assert is_salted_hash(VECTORS[0][0])
    assert is_salted_hash("{x-isSHA512, 15000}" + base64.b64encode(b"x" * 76).decode())
    assert not is_salted_hash("0123456789ABCDEF")  # BCODE
    assert not is_salted_hash("")


def test_matched_default_detects_and_ignores():
    assert matched_default("SAPCPIC", issha1("ADMIN")) == "ADMIN"
    assert matched_default("DDIC", issha1("19920706")) == "19920706"
    assert matched_default("SAP*", issha1("PASS")) == "PASS"
    assert matched_default("SAPCPIC", issha1("Str0ng-Unique!")) is None
    assert matched_default("SAPCPIC", "") is None  # no salted hash => nothing to check


def test_matched_default_via_bcode():
    # A CODVN B-only account (BCODE only) still gets its default password caught offline.
    assert matched_default("SAP*", "", "", "04C0A89A33C272F7") == "PASS"
    assert matched_default("DDIC", "", "", "61D26428640DBAB5") == "19920706"
    assert matched_default("SAP*", "", "", "0" * 16) is None


def test_matched_default_via_passcode():
    # EARLYWATCH's default is SUPPORT; detected via the PASSCODE hash alone (no salted hash).
    want = PASSCODE_GOLDEN[0][0]
    assert matched_default("EARLYWATCH", "", want) == "SUPPORT"
    assert matched_default("EARLYWATCH", "", "0" * 40) is None


def test_legacy_only_finding(tmp_path):
    rows = [
        synth._row("100", "LEGACYG", "G"),  # BCODE + PASSCODE, no salted hash
        synth._row("100", "LEGACYB", "B"),  # BCODE only
        synth._row("100", "MODERN", "I"),  # has PWDSALTEDHASH -> excluded
    ]
    p = tmp_path / "usr02.txt"
    p.write_bytes(synth.write_se16(rows).encode("utf-8"))
    conn = db.connect(tmp_path / "w.db", create=True)
    for plan in importer.prepare_usr02_import(conn, p, "NPL", None, "lab", "auto"):
        importer.apply_import(conn, plan)

    findings = {f.key: f for f in compute_findings(conn, "NPL")}
    assert "legacy_only_hash" in findings
    items = " | ".join(findings["legacy_only_hash"].items)
    assert "LEGACYG" in items and "BCODE+PASSCODE" in items
    assert "LEGACYB" in items and "(BCODE)" in items
    assert "MODERN" not in items
    # params not imported -> usability note says so
    assert "not imported" in findings["legacy_only_hash"].note


def test_default_password_counts_as_cracked(tmp_path):
    """A default password is a known password: the account must count as cracked and exploitable."""
    from saperlipopette.queries import compute_stats, load_users
    from saperlipopette.scoring import compute_scores

    rows = [
        synth._row("100", "SAPCPIC", "H", ustyp="A", PWDSALTEDHASH=issha1("ADMIN")),  # default in use
        synth._row("100", "SAFE", "H", ustyp="A", PWDSALTEDHASH=issha1("Un1que!")),  # not a default
    ]
    p = tmp_path / "usr02.txt"
    p.write_bytes(synth.write_se16(rows).encode("utf-8"))
    conn = db.connect(tmp_path / "w.db", create=True)
    for plan in importer.prepare_usr02_import(conn, p, "NPL", None, "lab", "auto"):
        importer.apply_import(conn, plan)

    users = {u.bname: u for u in load_users(conn, "NPL")}
    assert users["SAPCPIC"].status.status.value == "cracked"
    assert users["SAPCPIC"].status.password == "ADMIN"
    assert users["SAFE"].status.status.value != "cracked"
    scored = {s.user.bname: s for s in compute_scores(conn, "NPL")}
    assert scored["SAPCPIC"].exploitable is True
    assert compute_stats(conn, "NPL")[0].by_status.get("cracked", 0) == 1


def test_default_password_finding_fires(tmp_path):
    rows = [
        synth._row("005", "SAPCPIC", "H", PWDSALTEDHASH=issha1("ADMIN")),  # default in use
        synth._row("005", "DDIC", "H", PWDSALTEDHASH=issha1("Un1que-Str0ng!")),  # safe
    ]
    p = tmp_path / "usr02.txt"
    p.write_bytes(synth.write_se16(rows).encode("utf-8"))
    conn = db.connect(tmp_path / "w.db", create=True)
    for plan in importer.prepare_usr02_import(conn, p, "NPL", None, "lab", "auto"):
        importer.apply_import(conn, plan)

    findings = {f.key: f for f in compute_findings(conn, "NPL")}
    assert "default_password_in_use" in findings
    hit = findings["default_password_in_use"]
    assert hit.severity == "critical" and hit.count == 1
    assert "SAPCPIC" in hit.items[0] and "ADMIN" in hit.items[0]
    assert "DDIC" not in " ".join(hit.items)


def test_leading_space_is_part_of_the_salt():
    """A leading space in the BNAME is a real value and must change BCODE/PASSCODE; a trailing
    space is only CHAR(12) padding and must be ignored. Regression for the matchers stripping both."""
    import hashlib

    from saperlipopette.sapcrypt import _MAGIC_G, _bcode, bcode_matches, passcode_matches

    pw = "secret"
    # BCODE: username is the salt (case-insensitive)
    h_space = _bcode(pw, " GI42")
    h_plain = _bcode(pw, "GI42")
    assert h_space != h_plain  # the leading space changes the hash
    assert bcode_matches(pw, " GI42", h_space)  # verified WITH the space
    assert not bcode_matches(pw, "GI42", h_space)  # stripping the space must NOT match
    assert bcode_matches(pw, "GI42   ", h_plain)  # trailing space is padding, ignored

    # PASSCODE: same rule (case-sensitive password)
    def passcode(pw_, user_):
        pwb = pw_.encode()
        u = user_.rstrip(" ").upper().encode()
        h1 = hashlib.sha1(pwb + u).digest()
        length = 32 + sum(b % 6 for b in h1[:10])
        offset = sum(b % 8 for b in h1[10:20])
        return hashlib.sha1(pwb + _MAGIC_G[offset : offset + length] + u).hexdigest().upper()

    pc_space = passcode(pw, " GI42")
    assert pc_space != passcode(pw, "GI42")
    assert passcode_matches(pw, " GI42", pc_space)
    assert not passcode_matches(pw, "GI42", pc_space)
    assert passcode_matches(pw, "GI42   ", passcode(pw, "GI42"))
