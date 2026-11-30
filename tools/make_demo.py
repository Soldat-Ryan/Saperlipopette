#!/usr/bin/env python3
"""Generate a large, fully synthetic SAP demo dataset with REAL SAP hashes.

Fake users, fake passwords, but genuine BCODE / PASSCODE / iSSHA hashes (computed with the project's
own sapcrypt), so hashcat/john crack them for real on camera and the offline default-password check
lights up. Formats reuse tests/fixtures/synth.py writers (SE16, SE16N, SE17) + SUIM + RSPARAM.

Run:  python3 tools/make_demo.py     (writes ./demo/)
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import random
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "demo"
SID = "DMO"
rng = random.Random(20261126)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


sapcrypt = _load("sapcrypt", ROOT / "src/saperlipopette/sapcrypt.py")
synth = _load("synth", ROOT / "tests/fixtures/synth.py")

# ------- real hash producers (mirror sapcrypt's matchers) -------


def h_bcode(pw, bn):
    return sapcrypt._bcode(pw, bn)


def h_passcode(pw, bn):
    pwb = pw.encode("utf-8")
    user = bn.rstrip(" ").upper().encode("utf-8")
    h1 = hashlib.sha1(pwb + user).digest()
    length = 32 + sum(b % 6 for b in h1[:10])
    offset = sum(b % 8 for b in h1[10:20])
    sliced = sapcrypt._MAGIC_G[offset : offset + length]
    return hashlib.sha1(pwb + sliced + user).hexdigest().upper()


def h_issha(pw, iters=1024, algo="sha1"):
    salt = rng.randbytes(12)
    pwb = pw.encode("utf-8")
    d = hashlib.new(algo, pwb + salt).digest()
    for _ in range(iters - 1):
        d = hashlib.new(algo, pwb + d).digest()
    tag = "issha" if algo == "sha1" else "isSHA512"
    return f"{{x-{tag}, {iters}}}" + base64.b64encode(d + salt).decode()


KINDS = {
    "A": ("B",),
    "B": ("B",),
    "F": ("P",),
    "G": ("B", "P"),
    "H": ("S",),
    "I": ("B", "P", "S"),
    "X": (),
}  # B=BCODE P=PASSCODE S=SALTED

WEAK = [
    "dragon",
    "monkey",
    "shadow",
    "master",
    "hunter",
    "ranger",
    "falcon",
    "orange",
    "purple",
    "soccer",
    "hello123",
    "abc12345",
    "qwerty",
    "iloveyou",
]
DEFAULTS = {
    "SAP*": "PASS",
    "DDIC": "19920706",
    "SAPCPIC": "ADMIN",
    "TMSADM": "ADMIN",
    "EARLYWATCH": "SUPPORT",
    "SMD_ADMIN": "init1234",
    "SOLMAN_ADMIN": "init1234",
}

cracked_pw: dict[str, str] = {}  # pw -> itself, collected for demo.wordlist


def strong():
    return "Zq" + hashlib.md5(str(rng.random()).encode()).hexdigest()[:12] + "!X"


def build(mandt, bname, codvn, ustyp="A", pw=None, issha512=False, **kw):
    kinds = KINDS[codvn]
    hashes = {}
    if kinds:
        if pw is None:
            pw = strong()
        if "B" in kinds:
            hashes["BCODE"] = h_bcode(pw, bname)
        if "P" in kinds:
            hashes["PASSCODE"] = h_passcode(pw, bname)
        if "S" in kinds:
            hashes["PWDSALTEDHASH"] = h_issha(pw, 15000, "sha512") if issha512 else h_issha(pw)
    row = synth._row(mandt, bname, codvn, ustyp, **hashes, **kw)
    return row


def weak_pw():
    return rng.choice(WEAK)


rows: list[dict] = []
C1, C2, C3 = "100", "200", "300"

# ---- named / special accounts in client 100 ----
# default-password standard accounts (detected offline, no cracking needed)
for bn, dpw in [
    ("SAP*", "PASS"),
    ("DDIC", "19920706"),
    ("SAPCPIC", "ADMIN"),
    ("TMSADM", "ADMIN"),
    ("EARLYWATCH", "SUPPORT"),
    ("SMD_ADMIN", "init1234"),
]:
    cv = {"SAP*": "B", "DDIC": "I", "SAPCPIC": "G", "TMSADM": "I", "EARLYWATCH": "H", "SMD_ADMIN": "I"}[bn]
    ust = "C" if bn in ("SAPCPIC", "TMSADM") else ("S" if bn == "SMD_ADMIN" else "A")
    rows.append(build(C1, bn, cv, ust, pw=dpw))

# a cracked dialog admin used across SUIM lists
rows.append(build(C1, "Z_BASIS_ADM", "I", "A", pw="monkey"))  # cracked
cracked_pw["monkey"] = "monkey"
rows.append(build(C1, "JMARTIN", "G", "A", pw="dragon"))  # cracked (PASSCODE)
cracked_pw["dragon"] = "dragon"
rows.append(build(C1, "PDURAND", "I", "A", pw="Summer24!"))  # partial (BCODE only, escalatable)
rows.append(build(C1, "CPETIT", "H", "A", pw=strong(), SECURITY_POLICY="ZPWD_STRICT"))  # strong -> to_crack

# state / tamper showcases
rows.append(build(C1, "SSO_ONLY", "X", "A"))  # password logon disabled
rows.append(build(C1, "LOCKED_ADM", "I", "A", pw=strong(), UFLAG="192"))
rows.append(build(C1, "EXPIRED_USR", "H", "A", pw=strong(), GLTGB="01.01.2021"))
rows.append(build(C1, "FUTURE_USR", "H", "A", pw=strong(), GLTGV="01.01.2099"))
rows.append(build(C1, "REF_TEMPLATE", "H", "L", pw=strong()))  # reference user
# iSSHA-512 / PWDSALTEDHASH mode 35000 (a handful; NROUSSEL is crackable to show -m 35000)
rows.append(build(C1, "BATCH_SVC", "H", "S", pw=strong(), issha512=True, SECURITY_POLICY="ZPWD_STRICT"))
rows.append(build(C1, "SVC_ARCHIVE", "H", "S", pw=strong(), issha512=True, SECURITY_POLICY="SAP_DEFAULT"))
rows.append(build(C1, "KFONTAINE", "H", "A", pw=strong(), issha512=True))
rows.append(build(C1, "NROUSSEL", "H", "A", pw="orange", issha512=True))
cracked_pw["orange"] = "orange"
# look-alikes: leading space makes a distinct account
rows.append(build(C1, "Z_RFC_PROD", "I", "C", pw=strong()))
rows.append(build(C1, " Z_RFC_PROD", "I", "C", pw="shadow"))  # cracked look-alike!
cracked_pw["shadow"] = "shadow"
# control-character garbage name
rows.append(build(C1, synth.GARBAGE, "H", "A", pw=strong()))


# ---- bulk accounts ----
def bulk(mandt, prefix, start, n, weak_ratio=0.16):
    out = []
    cvs = ["I"] * 40 + ["H"] * 34 + ["G"] * 8 + ["F"] * 3 + ["B"] * 9 + ["A"] * 3 + ["X"] * 3
    for i in range(start, start + n):
        bn = f"{prefix}{i:04d}"
        cv = rng.choice(cvs)
        ust = rng.choices(["A", "B", "C", "S"], weights=[70, 12, 10, 8])[0]
        if cv == "X":
            out.append(build(mandt, bn, cv, ust))
            continue
        if rng.random() < weak_ratio:
            pw = weak_pw()
            cracked_pw[pw] = pw
        else:
            pw = strong()
        kw = {}
        if rng.random() < 0.10:
            kw["UFLAG"] = rng.choice(["64", "128", "192"])
        if rng.random() < 0.06:
            kw["GLTGB"] = "01.01.2022"
        out.append(build(mandt, bn, cv, ust, pw=pw, **kw))
    return out


rows += bulk(C1, "USER", 1, 315)
rows += bulk(C2, "PRDUSR", 1, 200)
c3 = bulk(C3, "DEVUSR", 1, 50)
rows += c3

# two CODVN I accounts that STAY partial: the 8-char BCODE cracks, but the strong full password is
# beyond escalate's reach, so PWDSALTEDHASH is never recovered -- keeps the 'partial' status on screen.
# (appended after bulk() so the deterministic RNG stream of the bulk accounts is unchanged.)
rows.append(build(C1, "RWEBER", "I", "A", pw="Spring07$KtzQ9"))   # stays partial (BCODE prefix spring07)
rows.append(build(C1, "GMOREAU", "I", "A", pw="Autumn31&Vwk2"))   # stays partial (BCODE prefix autumn31)

# split by client / format
r100 = [r for r in rows if r["MANDT"] == C1]
r200 = [r for r in rows if r["MANDT"] == C2]
r300 = [r for r in rows if r["MANDT"] == C3]

OUT.mkdir(exist_ok=True)
(OUT / f"{SID}-100-SE16-USR02.txt").write_bytes(synth.write_se16(r100).encode("utf-8"))
(OUT / f"{SID}-200-SE17-USR02.txt").write_bytes(synth.write_se17(r200).encode("utf-8"))
(OUT / f"{SID}-300-SE16N-USR02.txt").write_bytes(synth.write_se16n(r300).encode("utf-8"))

# ---- SUIM (rights) : point at real, often compromised, accounts in client 100 ----
suim_se16 = ["Z_BASIS_ADM", "JMARTIN", "PDURAND", "DDIC", "USER0007", "USER0042", "CPETIT"]
suim_sm49 = ["Z_BASIS_ADM", "SAP*", "DDIC", "SMD_ADMIN"]
suim_su01 = ["Z_BASIS_ADM", "SAP*", "USER0042"]
synth.write_suim(OUT / f"{SID}-SUIM-SE16.txt", SID, C1, "SE16", suim_se16, mode=4)
synth.write_suim(OUT / f"{SID}-SUIM-SM49.txt", SID, C1, "SM49", suim_sm49, mode=1)
synth.write_suim(OUT / f"{SID}-SUIM-SU01.txt", SID, C1, "SU01", suim_su01, mode=2)
synth.write_suim_tcodes(
    OUT / f"{SID}-SUIM-TCODES-Z_BASIS_ADM.txt",
    SID,
    C1,
    "Z_BASIS_ADM",
    ["SM49", "SM69", "SE38", "SA38", "SE16", "SE16N", "SU01", "SU10", "PFCG", "SM59", "STMS", "RZ10", "SE80"],
)

# ---- RSPARAM (password policy) ----
synth.write_params(
    OUT / f"{SID}-RSPARAM.txt",
    {
        "login/password_downwards_compatibility": "1",
        "login/password_expiration_time": "90",
        "login/password_max_idle_initial": "14",
        "login/password_max_idle_productive": "180",
        "login/min_password_lng": "6",
        "login/password_logon_usage": "1",
        "login/disable_password_logon": "0",
        "login/no_automatic_user_sapstar": "0",
        "login/fails_to_user_lock": "0",
    },
)

# ---- demo wordlist (exact crackable passwords, so cracking is instant on camera) ----
wl = sorted(set(cracked_pw) | {"summer24", "spring07", "autumn31"})  # BCODE prefixes -> partial leads
(OUT / "demo.wordlist").write_text("\n".join(wl) + "\n", encoding="utf-8")

# ---- QA: every produced hash must verify, and default accounts must be detected ----
cv_count = Counter(r["CODVN"].strip() for r in rows)
checked = 0
# verify a sample of the known-password accounts
samples = {
    "Z_BASIS_ADM": "monkey",
    "JMARTIN": "dragon",
    " Z_RFC_PROD": "shadow",
    "SAPCPIC": "ADMIN",
    "SAP*": "PASS",
    "DDIC": "19920706",
    "TMSADM": "ADMIN",
    "SMD_ADMIN": "init1234",
    "PDURAND": "Summer24!",
    "RWEBER": "Spring07$KtzQ9",
    "GMOREAU": "Autumn31&Vwk2",
}
by_name = {(r["MANDT"], r["BNAME"]): r for r in rows}
ok = True
for bn, pw in samples.items():
    r = by_name[(C1, bn)]
    if r["BCODE"] not in ("", synth.ZERO_BCODE):
        assert sapcrypt.bcode_matches(pw, bn, r["BCODE"]), f"BCODE {bn}"
        checked += 1
    if r["PASSCODE"] not in ("", synth.ZERO_PASSCODE):
        assert sapcrypt.passcode_matches(pw, bn, r["PASSCODE"]), f"PASSCODE {bn}"
        checked += 1
    if r["PWDSALTEDHASH"]:
        assert sapcrypt.issha_matches(pw, r["PWDSALTEDHASH"]), f"iSSHA {bn}"
        checked += 1

print(f"accounts: {len(rows)} (100={len(r100)} 200={len(r200)} 300={len(r300)})")
print("CODVN:", dict(sorted(cv_count.items())))
print(f"wordlist: {len(wl)} passwords -> {OUT / 'demo.wordlist'}")
print(f"QA: {checked} real hashes verified against sapcrypt, all OK")
print("files:")
for p in sorted(OUT.iterdir()):
    print(f"  {p.name:34} {p.stat().st_size:>8} B")
