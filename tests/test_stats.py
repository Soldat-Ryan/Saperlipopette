"""Hash-combination statistics (R19): accounts grouped by the exact set of hashes they hold."""

from saperlipopette.hashes import HashRow, Kind, Role
from saperlipopette.queries import hash_combo_label


def _h(kind, slot=0, value="x"):
    return HashRow("BOB", kind, slot, "", value, Role.REFERENCE, "", None)


def test_hash_combo_any_combination():
    # The canonical CODVN I combination.
    assert (
        hash_combo_label([_h(Kind.BCODE), _h(Kind.PASSCODE), _h(Kind.PWDSALTEDHASH)])
        == "BCODE+PASSCODE+PWDSALTEDHASH"
    )
    # Non-canonical combinations must be reported as-is (no CODVN presumption).
    assert hash_combo_label([_h(Kind.PWDSALTEDHASH), _h(Kind.BCODE)]) == "BCODE+PWDSALTEDHASH"
    assert hash_combo_label([_h(Kind.PWDSALTEDHASH)]) == "PWDSALTEDHASH only"
    assert hash_combo_label([_h(Kind.PASSCODE)]) == "PASSCODE only"
    assert hash_combo_label([_h(Kind.BCODE)]) == "BCODE only"
    assert hash_combo_label([]) == "no hash"


def test_hash_combo_ignores_history_and_empty():
    # OCOD/history (slot > 0) are previous passwords, not current hashes.
    assert hash_combo_label([_h(Kind.BCODE), _h(Kind.OCOD, slot=1)]) == "BCODE only"
    # An empty hash value does not count.
    assert hash_combo_label([_h(Kind.BCODE, value=""), _h(Kind.PWDSALTEDHASH)]) == "PWDSALTEDHASH only"
