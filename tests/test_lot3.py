"""Lot 3: SUIM parsing/import, scoring, findings, params, reports."""

from datetime import date

import pytest
import synth

from saperlipopette import findings, importer, params, rights, scoring
from saperlipopette.config import load_referential
from saperlipopette.parsers.suim import SuimParseError, parse_suim
from saperlipopette.reportdata import assemble
from saperlipopette.reports import build_excel, build_html
from saperlipopette.textio import read_text_file


@pytest.fixture
def loaded(conn, fixtures):
    for plan in importer.prepare_usr02_import(conn, fixtures["se16"], "SYN"):
        importer.apply_import(conn, plan)
    return conn


def crack(conn, bname, password, kind="pwdsaltedhash", role="reference", mandt="100"):
    value = conn.execute(
        "SELECT value FROM hashes h JOIN current_imports ci ON ci.id=h.import_id "
        "WHERE h.bname=? AND h.kind=? AND h.role=? AND ci.mandt=?",
        (bname, kind, role, mandt),
    ).fetchone()["value"]
    conn.execute(
        "INSERT INTO cracks(hash_kind,hash_value,password,source,imported_at) VALUES (?,?,?,'t','now')",
        (kind if kind != "ocod" else "bcode", value, password),
    )
    conn.commit()


# --------------------------------------------------------------------------- SUIM parsing


@pytest.mark.parametrize("mode", [1, 2, 3, 4])  # mode 4 = English export
@pytest.mark.parametrize("delimiter", ["pipe", "tab"])
def test_suim_parse_all_modes(tmp_path, mode, delimiter):
    bnames = ["DDIC", "SAP*", "J.DOE", " LEADING"]
    f = synth.write_suim(tmp_path / "s.txt", "ABC", "100", "SM49", bnames, mode=mode, delimiter=delimiter)
    res = parse_suim(read_text_file(f))
    assert res.sid == "ABC"
    assert res.mandt == "100"
    assert res.tcode == "SM49"
    assert res.announced_count == len(bnames)
    assert res.row_count == len(bnames)
    assert "DDIC" in res.bnames
    if delimiter == "pipe":  # leading space is significant and preserved in the fixed-width layout
        assert " LEADING" in res.bnames


def test_suim_parse_abbreviated_user_header(tmp_path):
    # Real exports abbreviate the user column header as "Util." (not the full "Utilisateur").
    dash = "-" * 60
    text = (
        "01.01.2026  Edition de liste dynamique  1\n" + dash + "\n"
        "Nbre utilisateurs s\u00e9lectionn\u00e9s:  3\n\n"
        "Syst\u00e8me  ABC  Mandant  100  V\u00e9rifi\u00e9 par  TESTER  01.01.2026\n\n"
        "Crit\u00e8res de s\u00e9lection :\n"
        "Code de transaction  SE16\n" + dash + "\n"
        "|  Util. |Nom complet |Groupe |Bloqu\u00e9|Type |Util. r\u00e9f.|Directive|\n" + dash + "\n"
        "|  DDIC | | | |B Syst. | | |\n"
        "|  SAP* | | | |A Dial. | | |\n"
        "|  J.DOE | | | |A Dial. | | |\n" + dash + "\n"
    )
    f = tmp_path / "util.txt"
    f.write_bytes(text.encode("utf-8"))
    res = parse_suim(read_text_file(f))
    assert res.sid == "ABC"
    assert res.mandt == "100"
    assert res.tcode == "SE16"
    assert res.bnames == ["DDIC", "SAP*", "J.DOE"]


@pytest.mark.parametrize("delimiter", ["pipe", "tab"])
def test_suim_tcodes_per_user(tmp_path, delimiter):
    tcodes = ["SE16", "SM49", "/ASU/START", "SUB%", "ZCUST"]  # incl. a '%' tcode and a Z-tcode
    f = synth.write_suim_tcodes(tmp_path / "t.txt", "NPL", "007", "SAP*", tcodes, delimiter=delimiter)
    res = parse_suim(read_text_file(f))
    assert res.by_user is True
    assert res.sid == "NPL" and res.mandt == "007"
    assert res.bname == "SAP*"
    assert res.tcode is None
    assert res.announced_count == len(tcodes)
    assert res.tcodes == tcodes  # order preserved, '%' tcode kept
    assert res.warnings == []


def test_suim_tcodes_per_user_import_stores_rights(tmp_path):
    from saperlipopette import db, importer, rights

    usr02 = tmp_path / "usr02.txt"
    usr02.write_bytes(synth.write_se16([synth._row("007", "SAP*", "I")]).encode("utf-8"))
    conn = db.connect(tmp_path / "w.db", create=True)
    for plan in importer.prepare_usr02_import(conn, usr02, "NPL", None, "007", "auto"):
        importer.apply_import(conn, plan)
    f = synth.write_suim_tcodes(tmp_path / "t.txt", "NPL", "007", "SAP*", ["SE16", "SM49", "PA20"])
    res = rights.import_suim(conn, f, None, None, "007")
    assert res.bname == "SAP*" and res.tcode is None and res.row_count == 3
    assert res.matched_accounts == 1  # SAP* is in the snapshot
    held = {r["tcode"] for r in conn.execute("SELECT tcode FROM user_tcodes WHERE bname='SAP*'")}
    assert held == {"SE16", "SM49", "PA20"}


def test_suim_coherence_warning(tmp_path):
    f = synth.write_suim(tmp_path / "s.txt", "ABC", "100", "SE16", ["A", "B"], mode=1, announced=5)
    res = parse_suim(read_text_file(f))
    assert res.announced_count == 5
    assert res.row_count == 2
    assert any("announces 5" in w for w in res.warnings)


def test_suim_no_table(tmp_path):
    f = tmp_path / "bad.txt"
    f.write_text("just some text\nno table here\n")
    with pytest.raises(SuimParseError):
        parse_suim(read_text_file(f))


def test_suim_latin1_encoding(tmp_path):
    f = tmp_path / "s.txt"
    body = synth.write_suim(tmp_path / "tmp.txt", "ABC", "100", "SM49", ["USERONE"], mode=1).read_text(
        "utf-8"
    )
    f.write_bytes(body.lstrip("﻿").encode("latin-1"))  # some SUIM exports are latin-1 with no BOM
    tf = read_text_file(f)
    assert tf.encoding in ("latin-1", "cp1252", "utf-8")
    res = parse_suim(tf)
    assert res.sid == "ABC" and res.bnames == ["USERONE"]


# --------------------------------------------------------------------------- SUIM import + cross-ref


def test_suim_import_and_match(loaded, tmp_path):
    conn = loaded
    f = synth.write_suim(tmp_path / "s.txt", "SYN", "100", "SM49", ["DDIC", "SAP*", "GHOST"], mode=2)
    res = rights.import_suim(conn, f)
    assert res.tcode == "SM49"
    assert res.row_count == 3
    assert res.matched_accounts == 2  # DDIC, SAP* exist; GHOST does not
    assert any("not in the current USR02 snapshot" in w for w in res.warnings)
    tcodes = rights.account_tcodes(conn, "SYN", "100")
    assert "SM49" in tcodes[("SYN", "100", "DDIC")]


def test_suim_system_mismatch_warning(loaded, tmp_path):
    conn = loaded
    f = synth.write_suim(tmp_path / "s.txt", "SYN", "100", "SM49", ["DDIC"], mode=1)
    res = rights.import_suim(conn, f, sid="OTH")
    assert any("!= requested OTH" in w for w in res.warnings)


# --------------------------------------------------------------------------- scoring


def test_scoring_ranks_exploitable_critical_first(loaded, tmp_path):
    conn = loaded
    crack(conn, "DDIC", "Secret1!")
    rights.import_suim(
        conn, synth.write_suim(tmp_path / "a.txt", "SYN", "100", "SM49", ["DDIC", "SAP*", "TMSADM"])
    )
    rights.import_suim(conn, synth.write_suim(tmp_path / "b.txt", "SYN", "100", "SE16", ["J.DOE"]))
    scored = {s.bname: s for s in scoring.compute_scores(conn, "SYN", "100")}
    ddic = scored["DDIC"]
    assert ddic.exploitable and "SM49" in ddic.critical and ddic.max_severity == "critical"
    assert ddic.score == pytest.approx(600)  # 100(crit) * 1.0(A) * 3(pw) * 2(exploitable)
    assert scored["TMSADM"].rfc_only  # CODVN I, type C
    assert not scored["SAP*"].exploitable  # not cracked
    top = scoring.compute_scores(conn, "SYN", "100")[0]
    assert top.bname == "DDIC"


def test_scoring_as_of_date(loaded, tmp_path):
    conn = loaded
    # EXPIRED account (GLTGB 2020): usable in 2019, not usable in 2025
    by2019 = {s.bname: s for s in scoring.compute_scores(conn, "SYN", "100", today=date(2019, 1, 1))}
    by2025 = {s.bname: s for s in scoring.compute_scores(conn, "SYN", "100", today=date(2025, 1, 1))}
    assert by2019["EXPIRED"].usable
    assert not by2025["EXPIRED"].usable


# --------------------------------------------------------------------------- findings


def test_findings(loaded, tmp_path):
    conn = loaded
    crack(conn, "DDIC", "Shared1!")
    crack(conn, "SVC_BATCH", "Shared1!", kind="pwdsaltedhash")  # reused password
    rights.import_suim(conn, synth.write_suim(tmp_path / "a.txt", "SYN", "100", "SM49", ["DDIC"]))
    found = {f.key: f for f in findings.compute_findings(conn, "SYN", "100", today=date(2025, 1, 1))}
    assert "compromised_critical" in found and "DDIC" in found["compromised_critical"].items[0]
    assert found["compromised_critical"].severity == "critical"
    assert "default_accounts" in found  # DDIC, SAP*, TMSADM are standard
    assert "weak_codvn" in found  # SAP* (B), J.DOE (G), FCODE (F), LEGACY_A (A)
    assert "reused_passwords" in found and found["reused_passwords"].count == 1
    assert "lookalike" in found  # DDIC / " DDIC"
    assert "corrupted_names" in found
    weak_names = found["weak_codvn"].items
    assert any("SAP*" in x for x in weak_names)


# --------------------------------------------------------------------------- params


def test_params_parse_and_store(conn, tmp_path):
    f = synth.write_params(tmp_path / "p.txt", {
        "login/min_password_lng": "8",
        "login/password_expiration_time": "90",
        "login/no_automatic_user_sapstar": "1",
    })  # fmt: skip
    res = params.import_params(conn, f, "SYN")
    assert res.count == 3
    assert res.params["login/min_password_lng"] == "8"
    assert not res.warnings
    stored = params.policy_for(conn, "SYN")
    assert stored["login/password_expiration_time"] == "90"


def test_params_empty_warns(conn, tmp_path):
    f = tmp_path / "p.txt"
    f.write_text("no parameters here\njust text\n")
    res = params.import_params(conn, f, "SYN")
    assert res.count == 0
    assert any("no profile parameter" in w for w in res.warnings)


# --------------------------------------------------------------------------- config


def test_referential_builtin_and_json_override(tmp_path):
    ref = load_referential()
    assert ref.severity("SM49") == "critical"
    assert ref.severity("SE16") == "high"
    assert not ref.is_critical("ZZZ")
    override = tmp_path / "crit.json"
    override.write_text('{"tcodes": {"ZZZ": {"severity": "critical", "impact": "x"}}}')
    custom = load_referential(str(override))
    assert custom.is_critical("ZZZ")
    assert custom.score.password_known == 3.0  # falls back to built-in score


# --------------------------------------------------------------------------- reports


def test_excel_report(loaded, tmp_path):
    conn = loaded
    crack(conn, "DDIC", "Secret1!")
    rights.import_suim(conn, synth.write_suim(tmp_path / "a.txt", "SYN", "100", "SM49", ["DDIC"]))
    data = assemble(conn, "SYN")
    out = build_excel(data, tmp_path / "r.xlsx")
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.load_workbook(out)
    assert {"SYN-100", "SYN-200"} <= set(wb.sheetnames)  # annex: one sheet per SID/client
    # control characters from the garbage account must not break the workbook
    detail = wb["SYN-100"]
    names = [detail.cell(row=r, column=3).value for r in range(2, detail.max_row + 1)]
    assert any(n and "\\x1c" in n for n in names)


def test_html_report_is_offline(loaded, tmp_path):
    conn = loaded
    crack(conn, "DDIC", "Secret1!")
    rights.import_suim(conn, synth.write_suim(tmp_path / "a.txt", "SYN", "100", "SM49", ["DDIC"]))
    data = assemble(conn, "SYN", hide_pwd=True)
    out = build_html(data, tmp_path / "r.html")
    text = out.read_text(encoding="utf-8")
    assert "http://" not in text and "https://" not in text and "//cdn" not in text
    assert "<svg" in text and "Findings" in text
    assert "Secret1!" not in text  # hidden
    assert "Sec" in text  # masked prefix present


def test_report_status_and_exploitable_counts(loaded, tmp_path):
    conn = loaded
    crack(conn, "DDIC", "Secret1!")
    data = assemble(conn, "SYN")
    assert data.total_cracked == 1
    assert data.total_exploitable == 1  # DDIC usable + cracked
    assert data.total_accounts == 18
