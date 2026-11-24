"""Password-policy usability signals (R22): possibilities, never assertions."""

from datetime import date

from saperlipopette.hashes import HashRow, Kind, Role
from saperlipopette.policy import policy_notes

TODAY = date(2026, 1, 1)


def _h(kind):
    return HashRow("BOB", kind, 0, "", "x", Role.REFERENCE, "", None)


def test_no_policy_no_notes():
    assert policy_notes({}, "I", [_h(Kind.PWDSALTEDHASH)], {}, TODAY) == []


def test_legacy_only_when_downwards_compat_off():
    pol = {"login/password_downwards_compatibility": "0"}
    notes = policy_notes({}, "G", [_h(Kind.BCODE), _h(Kind.PASSCODE)], pol, TODAY)
    assert any("no password logon" in n for n in notes)
    # a salted hash present -> the weak hash is not the only option
    assert policy_notes({}, "I", [_h(Kind.PWDSALTEDHASH), _h(Kind.BCODE)], pol, TODAY) == []
    # downwards_compat != 0 -> weak hashes still accepted
    pol_on = {"login/password_downwards_compatibility": "1"}
    assert policy_notes({}, "G", [_h(Kind.BCODE)], pol_on, TODAY) == []


def test_expiration():
    pol = {"login/password_expiration_time": "90"}
    notes = policy_notes({"PWDCHGDATE": "01.01.2024"}, "H", [_h(Kind.PWDSALTEDHASH)], pol, TODAY)
    assert any("possibly expired" in n for n in notes)
    # recently changed -> no note
    assert policy_notes({"PWDCHGDATE": "15.12.2025"}, "H", [_h(Kind.PWDSALTEDHASH)], pol, TODAY) == []
    # expiration disabled (0) -> never
    pol_off = {"login/password_expiration_time": "0"}
    assert policy_notes({"PWDCHGDATE": "01.01.2000"}, "H", [_h(Kind.PWDSALTEDHASH)], pol_off, TODAY) == []


def test_idle_productive_and_initial():
    prod = policy_notes(
        {"PWDINITIAL": "0", "PWDLGNDATE": "01.01.2024"},
        "H", [_h(Kind.PWDSALTEDHASH)], {"login/password_max_idle_productive": "180"}, TODAY,
    )  # fmt: skip
    assert any("idle" in n for n in prod)
    init = policy_notes(
        {"PWDINITIAL": "1", "PWDSETDATE": "01.01.2024"},
        "H", [_h(Kind.PWDSALTEDHASH)], {"login/password_max_idle_initial": "14"}, TODAY,
    )  # fmt: skip
    assert any("initial password possibly deactivated" in n for n in init)
