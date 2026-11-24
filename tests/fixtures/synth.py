"""Synthetic USR02 dataset and writers reproducing the SAP GUI export layouts.

Names and hashes are fake: hashes are deterministic digests of the account name, NOT real SAP
hashes; a synthetic potfile maps them to known passwords (Lot 2). Run this module to regenerate
the static files in this folder:  python tests/fixtures/synth.py
"""

from __future__ import annotations

import base64
import copy
import csv
import hashlib
import io
from pathlib import Path

HERE = Path(__file__).parent

TECH = [
    "MANDT", "BNAME", "BCODE", "GLTGV", "GLTGB", "USTYP", "CLASS", "LOCNT", "UFLAG", "ACCNT",
    "ANAME", "ERDAT", "TRDAT", "LTIME",
    "OCOD1", "BCDA1", "CODV1", "OCOD2", "BCDA2", "CODV2", "OCOD3", "BCDA3", "CODV3",
    "OCOD4", "BCDA4", "CODV4", "OCOD5", "BCDA5", "CODV5",
    "VERSN", "CODVN", "TZONE", "ZBVMASTER", "PASSCODE", "PWDCHGDATE", "PWDSTATE", "RESERVED",
    "PWDHISTORY", "PWDLGNDATE", "PWDSETDATE", "PWDINITIAL", "PWDLOCKDATE", "PWDSALTEDHASH",
    "SECURITY_POLICY",
]  # fmt: skip

SE16N_LABELS = {
    "BNAME": "User Name", "BCODE": "Initial Password", "GLTGV": "Valid from", "GLTGB": "Valid to",
    "USTYP": "User Type", "CLASS": "Group", "LOCNT": "Failed", "UFLAG": "Lock", "ACCNT": "Account no",
    "ANAME": "Creator", "ERDAT": "Created On", "TRDAT": "Logon", "LTIME": "Logon",
    **{f"OCOD{i}": "Initial Password" for i in range(1, 6)},
    **{f"BCDA{i}": "Password" for i in range(1, 6)},
    **{f"CODV{i}": "Code vers." for i in range(1, 6)},
    "VERSN": "User master record version", "CODVN": "Code Vers.", "TZONE": "Time Zone", "ZBVMASTER": "CUA",
    "PASSCODE": "     Password Hash Value (SHA1, 160 Bit)", "PWDCHGDATE": "Password",
    "PWDSTATE": "Password Change", "RESERVED": "CUA Control", "PWDHISTORY": "Ext. Hist.",
    "PWDLGNDATE": "PW Logon", "PWDSETDATE": "PW Reset", "PWDINITIAL": "Initial PW", "PWDLOCKDATE": "PW Lock",
    "PWDSALTEDHASH": "Password Hash Value", "SECURITY_POLICY": "Policy",
}  # fmt: skip
USTYP_LABELS = {
    "A": "A Dialog",
    "B": "B System",
    "C": "C Communication",
    "S": "S Service",
    "L": "L Reference",
}

# SE17 splits a record into 5 blocks.
SE17_BLOCKS = [TECH[0:19], TECH[19:38], TECH[38:42], ["PWDSALTEDHASH"], ["SECURITY_POLICY"]]
SE17_TRUNC = {"ZBVMASTER": "ZBVMA", "PWDSTATE": "PWDST", "RESERVED": "RESER", "PWDHISTORY": "PWDHI",
              "PWDINITIAL": "PWDIN", "PWDLOCKDATE": "PWDLOCKDAT"}  # fmt: skip

ZERO_DATE = "00.00.0000"
ZERO_BCODE = "0" * 16
ZERO_PASSCODE = "0" * 40

# Garbage account name: FS control char, CR, a pipe and a TAB (all observed in real exports).
GARBAGE = "\x1cG|R\rB\tX"


def fake_bcode(seed: str) -> str:
    return hashlib.md5(f"bcode:{seed}".encode()).hexdigest()[:16].upper()


def fake_passcode(seed: str) -> str:
    return hashlib.sha1(f"passcode:{seed}".encode()).hexdigest().upper()


def fake_issha1024(seed: str) -> str:
    raw = hashlib.sha256(f"issha:{seed}".encode()).digest()
    return "{x-issha, 1024}" + base64.b64encode(raw).decode()


def fake_issha512(seed: str) -> str:
    raw = hashlib.sha512(f"issha512:{seed}".encode()).digest() + hashlib.sha256(seed.encode()).digest()
    return "{x-isSHA512, 15000}" + base64.b64encode(raw).decode()


def _row(mandt: str, bname: str, codvn: str, ustyp: str = "A", **kw: str) -> dict[str, str]:
    r = dict.fromkeys(TECH, "")
    r.update(
        MANDT=mandt, BNAME=bname, CODVN=codvn, USTYP=ustyp, GLTGV=ZERO_DATE, GLTGB=ZERO_DATE, CLASS="SYNTH",
        LOCNT="0", UFLAG="0", ANAME="CREATOR", ERDAT="01.02.2021", TRDAT="15.03.2024", LTIME="10:11:12",
        TZONE="CET", PWDCHGDATE="01.02.2021", PWDSTATE="0", RESERVED="0", PWDHISTORY="1",
        PWDLGNDATE="15.03.2024", PWDSETDATE="01.02.2021", PWDINITIAL="2", PWDLOCKDATE=ZERO_DATE,
        BCODE=ZERO_BCODE, PASSCODE=ZERO_PASSCODE,
    )  # fmt: skip
    for i in range(1, 6):
        r[f"OCOD{i}"] = ZERO_BCODE
        r[f"BCDA{i}"] = ZERO_DATE
    hashes = {
        "A": ("BCODE",), "B": ("BCODE",), "F": ("PASSCODE",), "G": ("BCODE", "PASSCODE"),
        "H": ("PWDSALTEDHASH",), "I": ("BCODE", "PASSCODE", "PWDSALTEDHASH"), "X": (),
    }[codvn]  # fmt: skip
    if "BCODE" in hashes:
        r["BCODE"] = fake_bcode(bname)
    if "PASSCODE" in hashes:
        r["PASSCODE"] = fake_passcode(bname)
    if "PWDSALTEDHASH" in hashes:
        r["PWDSALTEDHASH"] = fake_issha1024(bname)
    r.update(kw)
    return r


def dataset() -> list[dict[str, str]]:
    """18 accounts covering every CODVN, role, lock bit, validity case and user type."""
    rows = [
        _row("100", "DDIC", "H", "S"),
        _row("100", "SAP*", "B"),
        _row("100", "TMSADM", "I", "C"),
        _row("100", "J.DOE", "G", UFLAG="128", LOCNT="5"),
        _row("100", "LEGACY_A", "A"),
        _row("100", "FCODE", "F"),
        _row("100", "SSO_ONLY", "X"),
        _row(
            "100",
            "STALE_BC",
            "H",
            BCODE=fake_bcode("STALE_BC-old"),
            OCOD1=fake_bcode("STALE_BC-h1"),
            BCDA1="01.01.2023",
            CODV1="B",
            OCOD2=fake_bcode("STALE_BC-h2"),
            BCDA2="01.06.2022",
        ),
        _row("100", "LOCKED_ADM", "H", UFLAG="192"),
        _row("100", "EXPIRED", "H", GLTGB="01.01.2020"),
        _row("100", "FUTURE", "H", GLTGV="01.01.2099", CODVN=" H"),  # tampered field: leading space
        _row("100", "REFUSR", "H", "L", CLASS=" HIDDEN", ANAME=" CREATOR"),  # free text keeps it
        _row("100", "SVC_BATCH", "H", "S", PWDSALTEDHASH=fake_issha512("SVC_BATCH")),
        _row("100", "EMPTYHASH", "H"),
        _row("100", GARBAGE, "H", ANAME="CREATOR", ERDAT="12.05.2025", GLTGB="01.07.2025"),
        _row("200", "DDIC", "H", "S", PWDSALTEDHASH=fake_issha1024("DDIC-200")),
        _row(
            "200",
            "USER200",
            "I",
            BCODE=fake_bcode("USER200"),
            PASSCODE=fake_passcode("USER200"),
            PWDSALTEDHASH=fake_issha1024("USER200"),
        ),
    ]
    rows[13]["PWDSALTEDHASH"] = ""  # EMPTYHASH: CODVN H but no hash
    # Look-alike: a LEADING space makes it a distinct account for SAP (seen in a real export)
    rows.append(_row("100", " DDIC", "H", "A", PWDSALTEDHASH=fake_issha1024(" DDIC-lookalike")))
    return rows


def copy_dataset() -> list[dict[str, str]]:
    return copy.deepcopy(dataset())


# --------------------------------------------------------------------------- writers


def _widths(rows: list[dict[str, str]], cols: list[str], headers: dict[str, str]) -> dict[str, int]:
    return {c: max(len(headers.get(c, c)), *(len(r[c]) for r in rows)) for c in cols}


def write_se16(rows: list[dict[str, str]]) -> str:
    cols = TECH
    w = _widths(rows, cols, {})
    header = "| |" + "|".join(c.ljust(w[c]) for c in cols) + "|"
    dash = "-" * len(header)
    fields = f"Displayed Fields:  {len(cols)} of  {len(cols)}        Fixed Columns:  2"
    out = ["Table:          USR02", fields, dash, header, dash]
    for r in rows:
        out.append("| |" + "|".join(r[c].ljust(w[c]) for c in cols) + "|")
    out.append(dash)
    return "﻿" + "\n".join(out) + "\n"


def write_se16n(rows: list[dict[str, str]]) -> str:
    cols = [c for c in TECH if c != "MANDT"]
    conv = []
    for r in rows:
        r2 = {c: ("" if r[c] == ZERO_DATE else r[c]) for c in cols}
        r2["USTYP"] = USTYP_LABELS.get(r["USTYP"], r["USTYP"])
        conv.append(r2)
    w = _widths(conv, cols, SE16N_LABELS)
    header = "|" + "|".join(SE16N_LABELS[c].ljust(w[c]) for c in cols) + "|"
    dash = "-" * len(header)
    out = [dash, header, dash]
    for r in conv:
        out.append("|" + "|".join(r[c].ljust(w[c]) for c in cols) + "|")
    out.append(dash)
    return "﻿" + "\n".join(out) + "\n"


def _title_box(count: int) -> list[str]:
    lines = [
        "| Table                USR02",
        "| Descr. synthét.      Données de connexion (utilisation côté noyau !!!)",
        f"| Nbre entrées         {count}",
    ]
    width = 85
    return ["-" * width, *[ln.ljust(width - 1) + "|" for ln in lines], "-" * width, ""]


def write_se17(rows: list[dict[str, str]], announced: int | None = None) -> str:
    out = _title_box(len(rows) if announced is None else announced)
    widths = [_widths(rows, b, {c: SE17_TRUNC.get(c, c) for c in b}) for b in SE17_BLOCKS]
    dash = "-" * 200

    def block_line(block: list[str], w: dict[str, int], values: dict[str, str]) -> list[str]:
        if block == ["PWDSALTEDHASH"]:
            v = values["PWDSALTEDHASH"]
            return ["|", v, "|"] if v else ["|", "|"]
        return ["| " + " | ".join(values[c].ljust(w[c]) for c in block) + " |"]

    out.append(dash)
    for b, w in zip(SE17_BLOCKS, widths, strict=True):
        names = {c: SE17_TRUNC.get(c, c) for c in b}
        out += block_line(b, w, names)
        out.append(dash)
    for r in rows:
        for b, w in zip(SE17_BLOCKS, widths, strict=True):
            out += block_line(b, w, r)
            out.append(dash)
    return "﻿" + "\n".join(out) + "\n"


def write_se17_tsv(rows: list[dict[str, str]]) -> str:
    """Tabs as padding: every column always takes the same number of tab-separated tokens."""
    pad = {c: 1 + (max(len(SE17_TRUNC.get(c, c)), *(len(r[c]) for r in rows)) // 8) for c in TECH}

    def line(block: list[str], values: dict[str, str]) -> str:
        if block == ["PWDSALTEDHASH"]:
            return values["PWDSALTEDHASH"]
        toks = [""]
        for i, c in enumerate(block):
            toks.append(values[c])
            if i < len(block) - 1:
                toks += [""] * (pad[c] - 1)
        return "\t".join(toks)

    out = ["", "\tTable\t\t\t\t\tUSR02", "\tDescr. synthét.\t\t\t\t\tDonnées de connexion",
           f"\tNbre entrées\t\t\t\t\t{len(rows)}", "", "", ""]  # fmt: skip
    names = {c: SE17_TRUNC.get(c, c) for c in TECH}
    for b in SE17_BLOCKS:
        out += [line(b, names), ""]
    for r in rows:
        for b in SE17_BLOCKS:
            out += [line(b, r), ""]
    return "﻿" + "\n".join(out) + "\n"


def write_se16_tsv(rows: list[dict[str, str]]) -> str:
    """Tab-delimited SE16 export: the 'Table:'/'Displayed Fields:' block, then one tab header row
    and one data row per record, each starting with an empty token. (Real exports also drop trailing
    EMPTY fields; that shortening is covered separately by test_se16_tsv_drops_trailing_empties.)"""
    cols = TECH
    header = "\t".join(["", *cols])
    fields = f"Displayed Fields:\t\t\t\t{len(cols)}\tof\t{len(cols)}\tFixed Columns:\t\t 2\tList Width\t1000"
    out = ["Table:\t\t\tUSR02", fields, "", header]
    for r in rows:
        out.append("\t".join(["", *[r[c] for c in cols]]))
    return "﻿" + "\n".join(out) + "\n"


def write_csv(rows: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(TECH)
    for r in rows:
        w.writerow([r[c] for c in TECH])
    return buf.getvalue()


WRITERS = {
    "se16": ("USR02_SE16.txt", write_se16, "utf-8"),
    "se16n": ("USR02_SE16N.txt", write_se16n, "utf-8"),
    "se17": ("USR02_SE17.txt", write_se17, "utf-8"),
    "se16-tsv": ("USR02_SE16_tabs.txt", write_se16_tsv, "utf-8"),
    "se17-tsv": ("USR02_SE17_tabs.txt", write_se17_tsv, "utf-8"),
    "csv": ("USR02.csv", write_csv, "cp1252"),
}


def write_all(target: Path = HERE, rows: list[dict[str, str]] | None = None) -> dict[str, Path]:
    rows = rows if rows is not None else dataset()
    paths = {}
    for fmt, (name, fn, enc) in WRITERS.items():
        data = rows if fmt != "se16n" else [r for r in rows if r["MANDT"] == "100"]
        p = target / name
        p.write_bytes(fn(data).encode(enc))
        paths[fmt] = p
    return paths


if __name__ == "__main__":
    for fmt, p in write_all().items():
        print(f"{fmt:9} -> {p}")


# --------------------------------------------------------------------------- SUIM / params


def write_suim(path, sid, mandt, tcode, bnames, mode=1, announced=None, delimiter="pipe"):
    """Synthetic SUIM export. mode 1/2/3 vary the header; delimiter 'pipe' or 'tab'."""
    n = announced if announced is not None else len(bnames)
    if mode == 1:
        meta = [
            "26.01.2026                 Edition de liste dynamique                 1",
            "-" * 80,
            f"Nbre utilisateurs sélectionnés:  {n}",
            "",
            f"Système                 {sid}  Mandant  {mandt}  Vérifié par   TESTER    26.01.2026  10:00:00",
            "",
            "Critères de sélection :",
            f"Code de transaction          {tcode}",
        ]
    elif mode == 2:
        meta = [
            "26.01.2026                 Edition de liste dynamique                 1",
            "-" * 80,
            f"Utilisateurs par critères de sél. complexe ({n} entrées sélectionnées)",
            "",
            f"Système (mandant) {sid} ( {mandt} ) Contrôlé par TESTER Contrôlé le 26.01.2026 10:00:00",
            "Critères pour rôles/profils",
            f" - Code transaction  {tcode}",
        ]
    elif mode == 4:  # English export (SUIM "Users by complex selection criteria")
        meta = [
            "08.10.2016                     Dynamic List Display                            1",
            "-" * 80,
            f"Number of Users Selected:  {n}",
            "",
            f"System              {sid}  Client  {mandt}  Checked by   SAP*    08.10.2016  16:46:00",
            "",
            "Selection Criteria:",
            f"Transaction Code         {tcode}",
        ]
    else:
        meta = [
            f"Utilisateurs par critères de sél. complexe ({n} entrées sélectionnées)",
            "",
            f"Système (mandant) {sid} ( {mandt} ) Contrôlé par TESTER Contrôlé le 26.01.2026 10:00:00",
            "Critères pour rôles/profils",
            f" - Code transaction  {tcode}",
        ]
    english = mode == 4
    if delimiter == "tab":
        header = (
            "\tUser name\tLong name\t\tUser Type" if english else "\tUtilisateur\tNom complet\t\tType d'util."
        )
        rows = [f"\t{b}\tfull {b}\t\tA Dial." for b in bnames]
        body = [header, "", *rows]
    else:
        if english:
            header = "|  User name|Long name|Group|Locked|User Type      |Ref. User|"
            rows = [f"|  {b:9}|full {b:4}|SUPER|      |A Dialog       |         |" for b in bnames]
        else:
            header = "|  Utilisateur |Nom complet                   |Groupe   |Type           |"
            rows = [f"|  {b:11}|full name {b:20}|GRP      |A Dial.        |" for b in bnames]
        dash = "-" * len(header)
        body = [dash, header, dash, *rows, dash]
    path.write_bytes(("﻿" + "\n".join([*meta, *body]) + "\n").encode("utf-8"))
    return path


def write_suim_tcodes(path, sid, mandt, bname, tcodes, announced=None, delimiter="pipe"):
    """Synthetic SUIM 'transactions per user' export (one user -> many tcodes)."""
    n = announced if announced is not None else len(tcodes)
    meta = [
        "08.10.2016                     Dynamic List Display                            1",
        "-" * 80,
        f"Number of transactions selected:   {n}",
        "",
        f"System              {sid}  Client  {mandt}  Checked by   SAP*    08.10.2016  16:46:00",
        "",
        "Selection Criteria:",
        f"User                    {bname}",
    ]
    if delimiter == "tab":
        header = "\tTransaction Code\t\tTransaction text"
        rows = [f"\t{tc}\t\ttext for {tc}" for tc in tcodes]
        body = [header, "", *rows]
    else:
        header = "|Transaction Code    |Transaction text                    |"
        dash = "-" * len(header)
        rows = [f"|{tc:20}|text for {tc:20}|" for tc in tcodes]
        body = [dash, header, dash, *rows, dash]
    path.write_bytes(("﻿" + "\n".join([*meta, *body]) + "\n").encode("utf-8"))
    return path


def write_params(path, params):
    lines = [f"{name:45} {value:>10} {value:>10}" for name, value in params.items()]
    path.write_text("Profile parameters (RSPARAM)\n\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return path
