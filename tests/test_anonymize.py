"""Structure-only anonymizer: structure preserved (same parse), every value masked, no overwrite."""

from saperlipopette.anonymize import structure_only
from saperlipopette.parsers.suim import parse_suim
from saperlipopette.textio import read_text_file

# Synthetic SUIM export (no real data): abbreviated "Util." header, pipe-delimited.
_SUIM = "\n".join(
    [
        "                     Utilisateurs sélectionnés",
        "",
        "Système      ABC  Mandant 100      Vérifié par TESTER     01.01.2026",
        "Code de transaction    SE16",
        "Nbre d'utilisateurs sélectionnés :    2",
        "-" * 60,
        "|  Util.    |Nom complet      |Groupe |Bloqué|Type |Util. réf.|",
        "-" * 60,
        "| DDIC      |Default User     |SUPER  |      |B    |          |",
        "| J.DOE     |John Doe         |USERS  |      |A    |          |",
        "-" * 60,
    ]
)


def test_structure_only_masks_every_value_but_keeps_labels():
    anon = structure_only(_SUIM)
    # No synthetic value survives (user names, SID, client, checker, full names, date).
    for secret in ("ABC", "TESTER", "DDIC", "J.DOE", "John Doe", "Default User", "01.01.2026"):
        assert secret not in anon, secret
    # Structural labels the parser keys on are preserved verbatim.
    for label in ("Util.", "Nom complet", "Système", "Mandant", "Code de transaction", "sélectionnés"):
        assert label in anon, label
    # Length-preserving: same number of lines, each line same length.
    src_lines, anon_lines = _SUIM.splitlines(), anon.splitlines()
    assert len(src_lines) == len(anon_lines)
    assert all(len(a) == len(b) for a, b in zip(src_lines, anon_lines, strict=True))


def test_structure_only_reproduces_the_same_parse(tmp_path):
    (tmp_path / "src.txt").write_text(_SUIM, encoding="utf-8")
    (tmp_path / "anon.txt").write_text(structure_only(_SUIM), encoding="utf-8")
    orig = parse_suim(read_text_file(tmp_path / "src.txt"))
    anon = parse_suim(read_text_file(tmp_path / "anon.txt"))
    # Same table shape: the parser still finds the header and the same number of users.
    assert len(orig.bnames) == len(anon.bnames) == 2
    assert anon.tcode  # a transaction code is still detected (its value is masked)


def test_separators_and_delimited_header_kept_verbatim():
    anon = structure_only(_SUIM).splitlines()
    assert set(anon[5]) <= {"-"}  # separator line untouched
    assert anon[6] == "|  Util.    |Nom complet      |Groupe |Bloqué|Type |Util. réf.|"  # header verbatim
