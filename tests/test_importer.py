import pytest
import synth

from saperlipopette import db, importer, queries
from saperlipopette.hashes import Status


def _import_all(conn, path, sid="SYN", **kw):
    ids = []
    for plan in importer.prepare_usr02_import(conn, path, sid, **kw):
        ids.append(importer.apply_import(conn, plan))
    return ids


def test_first_import_one_snapshot_per_client(conn, fixtures):
    plans = importer.prepare_usr02_import(conn, fixtures["se16"], "syn")
    assert [(p.sid, p.mandt, p.row_count) for p in plans] == [("SYN", "100", 16), ("SYN", "200", 2)]
    assert plans[0].diff.previous is None and len(plans[0].diff.added) == 16
    assert any("control characters" in w for w in plans[0].file_warnings)
    assert plans[0].lookalikes == [["DDIC", " DDIC"]]
    assert plans[0].name_flags["leading space"] == 1
    for p in plans:
        importer.apply_import(conn, p)
    assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 18
    assert conn.execute("SELECT COUNT(*) FROM current_users").fetchone()[0] == 18


def test_mandant_required_without_mandt_column(conn, fixtures):
    with pytest.raises(importer.ImportFailure, match="--mandant is required"):
        importer.prepare_usr02_import(conn, fixtures["se16n"], "SYN")
    plans = importer.prepare_usr02_import(conn, fixtures["se16n"], "SYN", mandant="100")
    assert [p.mandt for p in plans] == ["100"]


def test_mandant_filter_is_applied(conn, fixtures):
    plans = importer.prepare_usr02_import(conn, fixtures["se16"], "SYN", mandant=200)
    assert [(p.mandt, p.row_count) for p in plans] == [("200", 2)]
    assert any("other clients ignored" in w for w in plans[0].file_warnings)
    with pytest.raises(importer.ImportFailure, match="not found"):
        importer.prepare_usr02_import(conn, fixtures["se16"], "SYN", mandant="300")


@pytest.mark.parametrize(("sid", "ok"), [("PRD", True), ("p01", True), ("1AB", False), ("ABCD", False)])
def test_sid_validation(sid, ok):
    if ok:
        assert importer.validate_sid(sid) == sid.upper()
    else:
        with pytest.raises(importer.ImportFailure):
            importer.validate_sid(sid)


def test_identical_reimport_detected_even_from_another_format(conn, fixtures):
    _import_all(conn, fixtures["se16"])
    again = importer.prepare_usr02_import(conn, fixtures["se16"], "SYN")
    assert all(p.identical_to for p in again)
    assert all(p.diff.is_empty for p in again)
    other = importer.prepare_usr02_import(conn, fixtures["se17"], "SYN")
    assert all(p.identical_to for p in other)
    se16n = importer.prepare_usr02_import(conn, fixtures["se16n"], "SYN", mandant="100")
    assert se16n[0].identical_to is not None


def test_same_file_under_another_sid_is_reported(conn, fixtures):
    _import_all(conn, fixtures["se16"])
    plans = importer.prepare_usr02_import(conn, fixtures["se16"], "OTH")
    assert plans[0].identical_to is None
    assert {s["sid"] for s in plans[0].same_file_as} == {"SYN"}


def test_diff_after_changes(conn, fixtures, tmp_path):
    _import_all(conn, fixtures["se16"])
    rows = synth.copy_dataset()
    by = {(r["MANDT"], r["BNAME"]): r for r in rows}
    by[("100", "DDIC")]["PWDSALTEDHASH"] = synth.fake_issha1024("DDIC-new")
    by[("100", "J.DOE")]["UFLAG"] = "0"
    by[("100", "FCODE")]["CODVN"] = "H"
    by[("100", "FCODE")]["PWDSALTEDHASH"] = synth.fake_issha1024("FCODE")
    by[("100", "EXPIRED")]["GLTGB"] = "31.12.9999"
    by[("100", "SAP*")]["TRDAT"] = "01.01.2025"
    rows.remove(by[("100", "LEGACY_A")])
    rows.append(synth._row("100", "NEWBIE", "H"))
    changed = tmp_path / "changed.txt"
    changed.write_text(synth.write_se16(rows), encoding="utf-8")
    plan = next(p for p in importer.prepare_usr02_import(conn, changed, "SYN") if p.mandt == "100")
    d = plan.diff
    assert plan.identical_to is None
    assert d.added == ["NEWBIE"]
    assert d.removed == ["LEGACY_A"]
    assert dict(d.hash_changed) == {"DDIC": ["pwdsaltedhash"], "FCODE": ["pwdsaltedhash"]}
    assert d.uflag == [("J.DOE", 128, 0)]
    assert d.codvn == [("FCODE", "F", "H")]
    assert d.validity == [("EXPIRED", "- → 2020-01-01", "- → 9999-12-31")]
    assert d.trdat == [("SAP*", "2024-03-15", "2025-01-01")]
    new_id = importer.apply_import(conn, plan)
    old_id = new_id - 2  # mandant 100 of the first import
    assert importer.diff_imports(conn, old_id, new_id).counts() == d.counts()
    current = {u.bname for u in queries.load_users(conn, "SYN", "100")}
    assert "NEWBIE" in current and "LEGACY_A" not in current


def test_announced_count_mismatch_warning(conn, tmp_path):
    p = tmp_path / "se17.txt"
    p.write_text(synth.write_se17(synth.dataset(), announced=99), encoding="utf-8")
    plans = importer.prepare_usr02_import(conn, p, "SYN")
    assert any("announces 99 entries, 18 parsed" in w for w in plans[0].file_warnings)


def test_statuses_and_stats(conn, fixtures):
    _import_all(conn, fixtures["se16"])
    users = queries.load_users(conn)
    by = {(u.mandt, u.bname): u for u in users}
    assert by[("100", "SSO_ONLY")].status.status == Status.PASSWORD_DISABLED
    assert by[("100", "EMPTYHASH")].status.status == Status.NA
    assert by[("100", "DDIC")].status.status == Status.TO_CRACK
    # cracks are bound to the hash value
    ddic_hash = by[("100", "DDIC")].reference.value
    stale = next(h for h in by[("100", "STALE_BC")].hashes if h.role.value == "stale")
    conn.execute(
        "INSERT INTO cracks(hash_kind, hash_value, password, source, imported_at) "
        "VALUES ('pwdsaltedhash', ?, 'Summer2024!', 'test', 'now')",
        (ddic_hash,),
    )
    conn.execute(
        "INSERT INTO cracks(hash_kind, hash_value, password, source, imported_at) "
        "VALUES ('bcode', ?, 'OLDPASS', 'test', 'now')",
        (stale.value,),
    )
    users = queries.load_users(conn)
    by = {(u.mandt, u.bname): u for u in users}
    assert by[("100", "DDIC")].status.password == "Summer2024!"
    assert by[("100", "STALE_BC")].status.status == Status.TO_CRACK
    pwned = queries.filter_users(users, pwned_only=True)
    assert [u.bname for u in pwned] == ["DDIC"]
    disabled = queries.filter_users(users, statuses=["password_disabled"])
    assert [u.bname for u in disabled] == ["SSO_ONLY"]
    dialog_active = queries.filter_users(users, active_only=True, dialog_only=True)
    names = {u.bname for u in dialog_active}
    assert "J.DOE" not in names and "EXPIRED" not in names and "DDIC" not in names and "USER200" in names
    stats = {s.mandt: s for s in queries.compute_stats(conn, "SYN")}
    s = stats["100"]
    assert s.accounts == 16
    assert s.by_status["password_disabled"] == 1
    assert s.by_status["cracked"] == 1
    assert s.hashes[("bcode", "B", "stale")] == [1, 1]
    assert s.hashes[("ocod", "B", "history")] == [2, 0]
    assert s.hashes[("pwdsaltedhash", "x-issha512-15000", "reference")] == [1, 0]
    assert queries.mask_password("Summer2024!", True) == "Sum************"


def test_workspace_resolution(tmp_path, monkeypatch):
    base = tmp_path / "workspaces"
    with pytest.raises(db.WorkspaceError, match="no workspace"):
        db.resolve_path(None, base)
    p = db.create_workspace("clientA", base)
    assert p == base / "clientA.db"
    assert db.resolve_path(None, base) == p  # only one workspace
    db.create_workspace("clientB", base)
    with pytest.raises(db.WorkspaceError, match="several workspaces"):
        db.resolve_path(None, base)
    monkeypatch.setenv(db.ENV_WORKSPACE, "clientB")
    assert db.resolve_path(None, base) == base / "clientB.db"
    with pytest.raises(db.WorkspaceError, match="already exists"):
        db.create_workspace("clientA", base)
    with pytest.raises(db.WorkspaceError, match="invalid workspace name"):
        db.resolve_path("bad name!", base)


def test_duplicate_account_is_kept_with_suffix(conn, tmp_path):
    rows = synth.copy_dataset()
    dup = dict(rows[0])
    dup["TRDAT"] = "01.01.2020"
    rows.append(dup)
    p = tmp_path / "dup.txt"
    p.write_text(synth.write_se16(rows), encoding="utf-8")
    plan = importer.prepare_usr02_import(conn, p, "SYN", mandant="100")[0]
    assert plan.row_count == 17
    assert "DDIC [dup 2]" in {r.bname for r in plan.records}
    assert any("duplicate account 'DDIC'" in w for w in plan.warnings)
    importer.apply_import(conn, plan)
