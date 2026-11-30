"""Lot 2 integration: hash export, potfile import, statuses, wordlists, USH02."""

import pytest
import synth

from saperlipopette import exporter, history, importer, potfile, queries, wordlists
from saperlipopette.cracking import Tool
from saperlipopette.hashes import Role, Status


@pytest.fixture
def loaded(conn, fixtures):
    for plan in importer.prepare_usr02_import(conn, fixtures["se16"], "SYN"):
        importer.apply_import(conn, plan)
    return conn


def stored_hash(conn, bname, kind, mandt="100", role=None):
    sql = (
        "SELECT value, role FROM hashes h JOIN users u ON u.import_id=h.import_id AND u.bname=h.bname "
        "JOIN current_imports ci ON ci.id=h.import_id WHERE h.bname=? AND h.kind=? AND ci.mandt=?"
    )
    rows = [r for r in conn.execute(sql, (bname, kind, mandt)) if role is None or r["role"] == role]
    return rows[0]["value"] if rows else None


def write_hashcat_potfile(path, entries):
    """entries: list of (hash_value, is_salted, bname, password)."""
    lines = []
    for value, salted, bname, pw in entries:
        lines.append(f"{value}:{pw}" if salted else f"{bname}${value}:{pw}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_potfile_moves_accounts_to_the_right_status(loaded, tmp_path):
    conn = loaded
    ddic_ref = stored_hash(conn, "DDIC", "pwdsaltedhash", role="reference")
    tms_passcode = stored_hash(conn, "TMSADM", "passcode")
    jdoe_bcode = stored_hash(conn, "J.DOE", "bcode")
    fcode = stored_hash(conn, "FCODE", "passcode")
    stale = stored_hash(conn, "STALE_BC", "bcode", role="stale")
    pot = tmp_path / "hashcat.potfile"
    write_hashcat_potfile(pot, [
        (ddic_ref, True, "DDIC", "Summer2024!"),
        (tms_passcode, False, "TMSADM", "Passcode:With:Colons"),
        (jdoe_bcode, False, "J.DOE", "PART8CHR"),
        (fcode, False, "FCODE", "fcodepw"),
        (stale, False, "STALE_BC", "OldStale1"),
        ("deadbeefdeadbeef", False, "NOBODY", "orphan"),  # matches no snapshot
        ("total garbage line", False, "", ""),  # ignored
    ])  # fmt: skip
    res = potfile.import_potfile(conn, pot)
    assert res.tool == "hashcat/john"
    assert res.ignored == 1
    assert res.no_match == 1
    assert set(res.accounts_newly_cracked) == {"DDIC", "FCODE"}  # TMSADM (CODVN I) is only a passcode lead
    by = {u.bname: u for u in queries.load_users(conn, "SYN", "100")}
    assert by["DDIC"].status.status == Status.CRACKED and by["DDIC"].status.password == "Summer2024!"
    tms = by["TMSADM"].status
    # CODVN I: passcode cracked but PWDSALTEDHASH not -> partial lead, candidate kept
    assert tms.status == Status.PARTIAL and tms.password == "Passcode:With:Colons"
    jdoe = by["J.DOE"].status
    assert jdoe.status == Status.PARTIAL and jdoe.known_prefix == "PART8CHR"
    assert by["FCODE"].status.status == Status.CRACKED
    assert by["STALE_BC"].status.status == Status.TO_CRACK  # stale crack never flips the account


def test_reimport_potfile_is_idempotent_and_unknown_lines_never_crash(loaded, tmp_path):
    conn = loaded
    ddic = stored_hash(conn, "DDIC", "pwdsaltedhash", role="reference")
    pot = tmp_path / "p.potfile"
    pot.write_text(f"{ddic}:pw\n\x00\x01 binary junk\nnope\n$HEX[]:\n", encoding="utf-8")
    first = potfile.import_potfile(conn, pot)
    assert first.matched_hashes == 1
    second = potfile.import_potfile(conn, pot)
    assert second.accounts_newly_cracked == []  # already cracked


def test_john_potfile_format(loaded, tmp_path):
    conn = loaded
    fcode = stored_hash(conn, "FCODE", "passcode")
    pot = tmp_path / "john.pot"
    pot.write_text(f"$sapg$FCODE$ {fcode}:johnpw\n".replace("$ ", "$"), encoding="utf-8")
    res = potfile.import_potfile(conn, pot)
    assert res.tool == "john"
    assert "FCODE" in res.accounts_newly_cracked


def test_export_consolidated_and_skips_cracked(loaded, tmp_path, monkeypatch):
    conn = loaded
    db_path = tmp_path / "ws.db"
    # crack DDIC's reference so it is excluded from the export
    ddic = stored_hash(conn, "DDIC", "pwdsaltedhash", role="reference")
    conn.execute("INSERT INTO cracks(hash_kind, hash_value, password, source, imported_at) VALUES "
                 "('pwdsaltedhash', ?, 'x', 't', 'now')", (ddic,))  # fmt: skip
    res = exporter.export_hashes(conn, db_path, (Tool.HASHCAT,))
    assert res.skipped_cracked >= 1
    # consolidated: one file per kind (roles merged); at least these kinds appear
    kinds = {hf.kind.value for hf in res.files}
    assert {"bcode", "pwdsaltedhash"} <= kinds
    for hf in res.files:
        assert hf.path.is_file() and hf.count > 0
    assert any("-m 10300" in c for c in res.commands())
    # the STALE BCODE (role stale) is merged into the bcode export...
    stale = stored_hash(conn, "STALE_BC", "bcode", role="stale")
    bcode_lines = []
    for hf in res.files:
        if hf.kind.value == "bcode":
            bcode_lines += hf.path.read_text().splitlines()
    assert any(stale in ln for ln in bcode_lines)
    # ...and the cracked DDIC reference is not re-exported
    pwd_lines = []
    for hf in res.files:
        if hf.kind.value == "pwdsaltedhash":
            pwd_lines += hf.path.read_text().splitlines()
    assert ddic not in pwd_lines


def test_export_role_filter_and_x_issha512(loaded, tmp_path):
    conn = loaded
    db_path = tmp_path / "ws.db"
    res = exporter.export_hashes(conn, db_path, (Tool.JOHN,), roles=(Role.REFERENCE,))
    # role filter: the STALE BCODE must be absent when only references are exported
    stale = stored_hash(conn, "STALE_BC", "bcode", role="stale")
    all_lines = []
    for hf in res.files:
        all_lines += hf.path.read_text().splitlines()
    assert not any(stale in ln for ln in all_lines)
    # x-issha512 keeps its own file (one per variant), with hashcat mode 35000 / john saph
    svc = [hf for hf in res.files if hf.variant == "x-issha512-15000"]
    assert svc and svc[0].mode.hashcat == "35000" and svc[0].mode.john == "saph" and svc[0].tool is None


def test_unsafe_salt_goes_unreported_only_for_bad_names(loaded, tmp_path):
    conn = loaded
    db_path = tmp_path / "ws.db"
    # give the garbage-named account a BCODE so its unsafe salt is exercised
    gid = conn.execute(
        "SELECT h.import_id FROM hashes h JOIN current_imports ci ON ci.id=h.import_id "
        "WHERE h.bname=? LIMIT 1",
        (synth.GARBAGE,),
    ).fetchone()
    conn.execute(
        "INSERT INTO hashes(import_id, bname, kind, slot, variant, value, role, is_reference) "
        "VALUES (?, ?, 'bcode', 0, 'B', ?, 'reference', 1)",
        (gid["import_id"], synth.GARBAGE, "AB" * 8),
    )
    res = exporter.export_hashes(conn, db_path, (Tool.HASHCAT,))
    assert res.unsafe.get(("bcode", "B"), 0) >= 1


def test_wordlists(loaded, tmp_path):
    conn = loaded
    db_path = tmp_path / "ws.db"
    # crack a reference, a stale and a partial-bcode
    ddic = stored_hash(conn, "DDIC", "pwdsaltedhash", role="reference")
    stale = stored_hash(conn, "STALE_BC", "bcode", role="stale")
    jdoe = stored_hash(conn, "J.DOE", "bcode")
    now = "now"
    conn.executemany(
        "INSERT INTO cracks(hash_kind, hash_value, password, source, imported_at) VALUES (?,?,?,?,?)",
        [
            ("pwdsaltedhash", ddic, "Winter2024!", "t", now),
            ("bcode", stale, "oldpass", "t", now),
            ("bcode", jdoe, "ADMIN123", "t", now),
        ],
    )
    cracked = wordlists.wordlist_cracked(conn, db_path)
    words = cracked.path.read_text().splitlines()
    assert "Winter2024!" in words and "oldpass" in words  # stale password feeds the wordlist

    stale_only = wordlists.wordlist_cracked(conn, db_path, roles=(Role.STALE,))
    sw = stale_only.path.read_text().splitlines()
    assert "oldpass" in sw and "Winter2024!" not in sw

    esc = wordlists.wordlist_escalate(conn, db_path)
    ew = esc.path.read_text().splitlines()
    assert "admin123" in ew and "ADMIN123" in ew and "Admin123" in ew  # case variants of the partial
    assert "rules" in esc.extra and esc.extra["rules"].is_file()

    defaults = wordlists.wordlist_defaults(conn, db_path)
    assert "06071992" in defaults.path.read_text().splitlines()

    ctx_file = db_path.with_suffix("") / "context.toml"
    ctx_file.parent.mkdir(parents=True, exist_ok=True)
    ctx_file.write_text('client = "ACME"\nkeywords = ["acme", "lyon"]\nyears = [2024]\n')
    ctx = wordlists.wordlist_context(conn, db_path)
    cw = ctx.path.read_text().splitlines()
    assert "Acme2024!" in cw and "SYN100" in cw

    up = wordlists.export_user_passwords(conn, db_path, hide_pwd=True)
    assert any("Win***" in line for line in up.path.read_text().splitlines())


def test_wordlist_hex_for_control_chars(loaded, tmp_path):
    conn = loaded
    db_path = tmp_path / "ws.db"
    ddic = stored_hash(conn, "DDIC", "pwdsaltedhash", role="reference")
    conn.execute(
        "INSERT INTO cracks(hash_kind, hash_value, password, pw_encoding, source, imported_at) "
        "VALUES ('pwdsaltedhash', ?, ?, 'utf-8', 't', 'now')",
        (ddic, "a\tb"),
    )
    cracked = wordlists.wordlist_cracked(conn, db_path)
    assert "$HEX[610962]" in cracked.path.read_text().splitlines()


# --------------------------------------------------------------------------- USH02


def write_ush02(path, rows):
    """Minimal SE16-style USH02 file: MANDT|BNAME|CODVN|BCODE|PASSCODE|PWDSALTEDHASH|MODDA."""
    cols = ["MANDT", "BNAME", "CODVN", "BCODE", "PASSCODE", "PWDSALTEDHASH", "MODDA"]
    width = {c: max(len(c), *(len(r.get(c, "")) for r in rows)) for c in cols}
    head = "| |" + "|".join(c.ljust(width[c]) for c in cols) + "|"
    dash = "-" * len(head)
    lines = ["Table: USH02", dash, head, dash]
    for r in rows:
        lines.append("| |" + "|".join(r.get(c, "").ljust(width[c]) for c in cols) + "|")
    path.write_text("﻿" + "\n".join(lines) + "\n", encoding="utf-8")


def test_ush02_adds_history_without_changing_status(loaded, tmp_path):
    conn = loaded
    old_hash = synth.fake_issha1024("DDIC-old-2022")
    rows = [
        {"MANDT": "100", "BNAME": "DDIC", "CODVN": "H", "BCODE": "0" * 16, "PASSCODE": "0" * 40,
         "PWDSALTEDHASH": old_hash, "MODDA": "01.01.2022"},
        {"MANDT": "100", "BNAME": "GHOST", "CODVN": "H", "PWDSALTEDHASH": synth.fake_issha1024("ghost"),
         "MODDA": "01.01.2022"},  # not in snapshot
    ]  # fmt: skip
    f = tmp_path / "ush02.txt"
    write_ush02(f, rows)
    res = history.import_ush02(conn, f, "SYN")
    assert res.hashes_added == 1
    assert "GHOST" in res.unmatched_accounts
    ddic = next(u for u in queries.load_users(conn, "SYN", "100") if u.bname == "DDIC")
    assert any(h.role == Role.HISTORY and h.value == old_hash for h in ddic.hashes)
    assert ddic.status.status == Status.TO_CRACK  # history never changes status
    # a potfile cracking the history hash feeds the wordlist, account stays uncracked
    pot = tmp_path / "h.potfile"
    pot.write_text(f"{old_hash}:HistPw1\n", encoding="utf-8")
    potfile.import_potfile(conn, pot)
    ddic = next(u for u in queries.load_users(conn, "SYN", "100") if u.bname == "DDIC")
    assert ddic.status.status == Status.TO_CRACK
    cracked = wordlists.wordlist_cracked(conn, tmp_path / "ws.db")
    assert "HistPw1" in cracked.path.read_text().splitlines()
