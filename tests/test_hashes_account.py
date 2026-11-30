from datetime import date

import pytest
import synth

from saperlipopette import account
from saperlipopette.hashes import Kind, Role, Status, account_status, classify, role_for, salted_variant
from saperlipopette.records import normalize_rows


def records():
    recs, _ = normalize_rows(synth.dataset())
    return {(r.mandt, r.bname): r for r in recs}


@pytest.mark.parametrize(
    ("kind", "codvn", "role"),
    [
        (Kind.BCODE, "B", Role.REFERENCE), (Kind.BCODE, "A", Role.REFERENCE), (Kind.BCODE, "G", Role.SUPPORT),
        (Kind.BCODE, "I", Role.SUPPORT), (Kind.BCODE, "H", Role.STALE), (Kind.BCODE, "F", Role.STALE),
        (Kind.PASSCODE, "F", Role.REFERENCE), (Kind.PASSCODE, "G", Role.REFERENCE),
        (Kind.PASSCODE, "I", Role.SUPPORT), (Kind.PASSCODE, "H", Role.STALE),
        (Kind.PWDSALTEDHASH, "H", Role.REFERENCE), (Kind.PWDSALTEDHASH, "I", Role.REFERENCE),
        (Kind.PWDSALTEDHASH, "G", Role.STALE), (Kind.BCODE, "X", Role.STALE),
    ],
)  # fmt: skip
def test_role_table(kind, codvn, role):
    assert role_for(kind, codvn) == role


def test_salted_variants():
    assert salted_variant(synth.fake_issha1024("x")) == "x-issha-1024"
    assert salted_variant(synth.fake_issha512("x")) == "x-issha512-15000"
    assert salted_variant("{x-isSHA256, 5000}abc") == "x-issha256-5000"
    assert salted_variant("garbage") == "unknown"


def test_classify_stale_and_history():
    hs, notes = classify(records()[("100", "STALE_BC")])
    roles = sorted((h.kind.value, h.slot, h.role.value) for h in hs)
    assert roles == [("bcode", 0, "stale"), ("ocod", 1, "history"), ("ocod", 2, "history"),
                     ("pwdsaltedhash", 0, "reference")]  # fmt: skip
    assert not notes


def test_classify_legacy_variant_and_empty_reference():
    recs = records()
    hs, _ = classify(recs[("100", "LEGACY_A")])
    assert [(h.kind, h.variant, h.role) for h in hs] == [(Kind.BCODE, "A", Role.REFERENCE)]
    hs, _ = classify(recs[("100", "EMPTYHASH")])
    assert [(h.kind, h.role, h.value) for h in hs] == [(Kind.PWDSALTEDHASH, Role.EMPTY, "")]
    hs, _ = classify(recs[("100", "SSO_ONLY")])
    assert hs == []


def _status(bname, cracks, mandt="100"):
    rec = records()[(mandt, bname)]
    hs, _ = classify(rec)
    return account_status(rec.codvn, hs, lambda k, v: cracks.get((k, v)))


def test_status_cases():
    recs = records()
    f = {k: r.fields for k, r in recs.items()}
    tms = f[("100", "TMSADM")]
    assert _status("TMSADM", {}).status == Status.TO_CRACK
    st = _status("TMSADM", {(Kind.PWDSALTEDHASH, tms["PWDSALTEDHASH"]): "Secret1!"})
    assert (st.status, st.password, st.via) == (Status.CRACKED, "Secret1!", Kind.PWDSALTEDHASH)
    st = _status("TMSADM", {(Kind.PASSCODE, tms["PASSCODE"]): "Secret1!"})
    # CODVN I: a support-PASSCODE crack is a lead, not proof -> partial until the PWDSALTEDHASH is cracked
    assert (st.status, st.via, st.password) == (Status.PARTIAL, Kind.PASSCODE, "Secret1!")
    st = _status("TMSADM", {(Kind.BCODE, tms["BCODE"]): "SECRET1!"})
    assert (st.status, st.known_prefix) == (Status.PARTIAL, "SECRET1!")
    jd = f[("100", "J.DOE")]
    st = _status("J.DOE", {(Kind.PASSCODE, jd["PASSCODE"]): "pw"})
    assert st.status == Status.CRACKED  # CODVN G: the PASSCODE is the reference
    assert _status("J.DOE", {(Kind.BCODE, jd["BCODE"]): "PW"}).status == Status.PARTIAL
    stale = f[("100", "STALE_BC")]
    assert _status("STALE_BC", {(Kind.BCODE, stale["BCODE"]): "OLD"}).status == Status.TO_CRACK
    assert _status("SSO_ONLY", {}).status == Status.PASSWORD_DISABLED
    assert _status("EMPTYHASH", {}).status == Status.NA
    sap = f[("100", "SAP*")]
    assert _status("SAP*", {(Kind.BCODE, sap["BCODE"]): "PASS"}).status == Status.CRACKED


def test_uflag_and_validity():
    assert account.decode_uflag(0) == []
    assert account.decode_uflag(192) == ["admin (local)", "failed logons"]
    assert account.decode_uflag(96) == ["admin (global/CUA)", "admin (local)"]
    assert account.decode_uflag(65) == ["SAP BC", "admin (local)"]
    today = date(2025, 1, 1)
    recs = records()
    st = account.account_state(recs[("100", "EXPIRED")].fields, today)
    assert (st.validity, st.active) == ("expired", False)
    assert account.account_state(recs[("100", "FUTURE")].fields, today).validity == "not yet valid"
    assert account.account_state(recs[("100", "DDIC")].fields, today).active
    assert (
        account.lock_label(recs[("100", "LOCKED_ADM")].fields) == "locked (192: admin (local), failed logons)"
    )
    assert account.reasons(recs[("100", "SSO_ONLY")].fields, today) == ["password logon disabled (CODVN X)"]
    assert account.reasons(recs[("100", "REFUSR")].fields, today) == ["reference user"]
    gl = account.account_state({"GLTGB": "2025-01-01"}, today)
    assert gl.validity == "valid"  # GLTGB is inclusive
