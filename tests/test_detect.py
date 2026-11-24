"""Auto-detection of import type and best-effort SID, for the `import auto` command."""

import synth

from saperlipopette.detect import detect_import_kind, infer_sid
from saperlipopette.textio import read_text_file


def _tf(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return read_text_file(p)


def test_detect_usr02(tmp_path):
    p = tmp_path / "u.txt"
    p.write_bytes(synth.write_se16(synth.dataset()).encode("utf-8"))
    assert detect_import_kind(read_text_file(p)) == "usr02"
    assert infer_sid(read_text_file(p)) is None  # SID is not in USR02


def test_detect_usr02_tab(tmp_path):
    p = tmp_path / "u.txt"
    p.write_bytes(synth.write_se16_tsv(synth.dataset()).encode("utf-8"))
    assert detect_import_kind(read_text_file(p)) == "usr02"


def test_detect_se16n_not_suim(tmp_path):
    # SE16N uses field LABELS and has a 'User name' column, but it is USR02, not SUIM. It also has
    # no MANDT column, so the client is not in the data.
    p = tmp_path / "n.txt"
    p.write_bytes(synth.write_se16n(synth.dataset()).encode("utf-8"))
    tf = read_text_file(p)
    assert detect_import_kind(tf) == "usr02"
    assert "MANDT" not in tf.text.upper()[:2000]


def test_detect_ush02(tmp_path):
    txt = (
        "﻿Table:\t\t\tUSH02\n"
        "Displayed Fields:\t\t 19\tof\t19\n\n"
        "|MANDT|BNAME|MODDA|MODBE|BCODE|\n"
        "|007|DDIC|01.01.2020|SAP*|0000000000000000|\n"
    )
    assert detect_import_kind(_tf(tmp_path, "h.txt", txt)) == "ush02"


def test_detect_suim_users_per_tcode(tmp_path):
    p = synth.write_suim(tmp_path / "s.txt", "NPL", "007", "SE16", ["DDIC", "SAP*"], mode=4)
    assert detect_import_kind(read_text_file(p)) == "suim"
    assert infer_sid(read_text_file(p)) == "NPL"  # SID from the SUIM header


def test_detect_suim_tcodes_per_user(tmp_path):
    p = synth.write_suim_tcodes(tmp_path / "t.txt", "NPL", "007", "SAP*", ["SE16", "SM49"])
    assert detect_import_kind(read_text_file(p)) == "suim"


def test_detect_params_and_sid(tmp_path):
    p = synth.write_params(tmp_path / "p.txt", {f"login/p{i}": "1" for i in range(5)})
    assert detect_import_kind(read_text_file(p)) == "params"
    # SID derivable from a DIR path; no client (params are system-wide)
    p2 = tmp_path / "p2.txt"
    p2.write_text("Profile parameters (RSPARAM)\n\nDIR_DATA   /usr/sap/NPL/D00/data\nlogin/x 1 1\n")
    assert infer_sid(read_text_file(p2), "params") == "NPL"


def test_detect_unknown(tmp_path):
    assert detect_import_kind(_tf(tmp_path, "x.txt", "just some random text\nnothing to see\n")) == "unknown"
