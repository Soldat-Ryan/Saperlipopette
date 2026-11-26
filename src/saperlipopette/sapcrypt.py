"""Offline check of a candidate password against a stored SAP password hash (all CODVN versions).

A guess is verified with no cracking tool, which powers the "default password still set" check
(defaults.matched_default) - the offline equivalent of report RSUSR003. Supported:
- PWDSALTEDHASH (CODVN H/I): iSSHA-1 ``{x-issha, N}`` and iSSHA-512 ``{x-isSHA512, N}`` - the salt
  is embedded in the value;
- PASSCODE (CODVN F/G): SHA-1 with the username as salt and a 160-byte magic slice;
- BCODE (CODVN B): SAP's legacy MD5 "walldorf" scheme with the username as salt.

Every construction is pinned by a known-answer test (see test_default_password / test_sapcrypt):
the iSSHA-1 and iSSHA-512 public vectors, and public + lab BCODE/PASSCODE vectors. iSSHA-512 has
only the one public vector, but a wrong guess can never be a false positive.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

# "{x-issha, 1024}<base64>"  /  "{x-isSHA512, 15000}<base64>"
_TAG = re.compile(r"\{x-(issha|isSHA512),\s*(\d+)\}(.+)$")
_ALGO = {"issha": ("sha1", 20), "isSHA512": ("sha512", 64)}


def issha_matches(password: str, stored: str) -> bool:
    """True when ``password`` reproduces the stored ``{x-issha, N}`` / ``{x-isSHA512, N}`` hash.

    Blob = base64(digest || salt). Digest = SHA(password || salt), then iterated N-1 times as
    SHA(password || digest) - the password is PREPENDED each round.
    """
    m = _TAG.match(stored.strip())
    if not m:
        return False
    tag, iterations, b64 = m.group(1), int(m.group(2)), m.group(3)
    algo, dlen = _ALGO[tag]
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(blob) <= dlen or iterations < 1:
        return False
    digest, salt = blob[:dlen], blob[dlen:]
    pw = password.encode("utf-8")
    h = hashlib.new(algo, pw + salt).digest()
    for _ in range(iterations - 1):
        h = hashlib.new(algo, pw + h).digest()
    return h == digest


def is_salted_hash(stored: str) -> bool:
    """True when ``stored`` is a PWDSALTEDHASH this module can verify offline."""
    return bool(stored) and _TAG.match(stored.strip()) is not None


# CODVN F/G (PASSCODE) 160-byte magic table (from John the Ripper's sapG; pinned by the SAPCPIC
# lab vector and the public "hauser"/VAN vector in test_default_password).
_MAGIC_G = bytes.fromhex(
    "91ac51149f675443"
    "24e73be028747bc2"
    "863313eb5a4fcb5c"
    "080a73370e5d1c2f"
    "338fe6e5f89baedd"
    "16f24b8d2ce1d4dc"
    "b0cbdf9dd4706d17"
    "f94d423f9b1b1194"
    "9f5bc19b06059d03"
    "9d5e138a1e9a6ae8"
    "d97c141758c72af6"
    "a199630ad7fd70c3"
    "f65e74130"
    "3c90b04269"
    "8f7268a929325b0"
    "a20d23ed63796d13"
    "32fa3c35029aa3b3"
    "dd8e0a24bf51c37c"
    "cd559f37af944c29"
    "085282b23b4e379f"
    "170791113bfdcd"
)


# CODVN B (BCODE): SAP's legacy MD5 "walldorf" scheme. Constants from John the Ripper's sapB, pinned
# by the public vector 12850413/46813230 -> 1470EF2F683C956D and the SAPCPIC/ADMIN lab vector.
_BCODE_ARR = bytes.fromhex(
    "1477f3d4bb7123d003ff479355aa6691f2886b99bfcb321a19d9a7822249a251e2b733718b9f5d014470ae11ef28f00d"
)
# Character map applied to password and username: digits/letters are remapped, a-z == A-Z (so BCODE
# is case-insensitive), control and high-bit bytes -> 0xFF. Bytes 32..127 are defined; 0..31 and
# 128..255 are 0xFF.
_TT_32_127 = (
    "3f 40 41 50 43 44 45 4b 47 48 4d 4e 54 51 53 46 35 36 37 38 39 3a 3b 3c 3d 3e 56 55 5c 49 5d 4a "
    "42 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 58 5b 59 ff 52 "
    "4c 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 57 5e 5a 4f ff"
)
_TRANSTABLE = b"\xff" * 32 + bytes.fromhex(_TT_32_127.replace(" ", "")) + b"\xff" * 128
assert len(_TRANSTABLE) == 256


def _bcode(password: str, username: str) -> str:
    key = bytes(_TRANSTABLE[b] for b in password[:8].rstrip(" ").encode("latin-1"))
    salt = bytes(_TRANSTABLE[b] for b in username[:12].rstrip(" ").encode("latin-1"))
    t = hashlib.md5(key + salt).digest()
    sum20 = (t[0] & 3) + (t[1] & 3) + (t[2] & 3) + (t[3] & 3) + ((t[5] & 3) | 0x20)
    out = bytearray()
    i1 = i2 = i3 = 0
    while i2 < sum20:
        if i1 < len(key):
            if t[15 - i1] & 1:
                out.append(_BCODE_ARR[47 - i1])
                i2 += 1
            out.append(key[i1])
            i2 += 1
            i1 += 1
        if i3 < len(salt):
            out.append(salt[i3])
            i2 += 1
            i3 += 1
        out.append(_BCODE_ARR[i2 - i1 - i3])
        i2 += 1
        out.append(0)
        i2 += 1
    final = hashlib.md5(bytes(out[:sum20])).digest()
    return bytes(final[i] ^ final[i + 8] for i in range(8)).hex().upper()


def bcode_matches(password: str, bname: str, bcode_hex: str) -> bool:
    """True when ``password`` reproduces the account's BCODE (CODVN B). Case-insensitive; the
    username is the salt (uppercased via the SAP transtable)."""
    want = (bcode_hex or "").strip().upper()
    if len(want) != 16 or want == "0" * 16:
        return False
    return _bcode(password, bname.rstrip(" ")) == want  # leading space is part of the salt


def passcode_matches(password: str, bname: str, passcode_hex: str) -> bool:
    """True when ``password`` reproduces the account's PASSCODE (CODVN F/G, SHA-1 based).

    H1 = SHA1(password || user); a slice of the magic table is chosen from H1
    (length 32 + sum(H1[0:10] % 6), offset sum(H1[10:20] % 8)); PASSCODE = SHA1(password || slice
    || user). Salt is the username, uppercased. Case-sensitive on the password.
    """
    want = (passcode_hex or "").strip().upper()
    if len(want) != 40 or want == "0" * 40:
        return False
    pw = password.encode("utf-8")
    user = bname.rstrip(" ").upper().encode("utf-8")  # keep leading space; drop CHAR padding
    h1 = hashlib.sha1(pw + user).digest()
    length = 32 + sum(b % 6 for b in h1[:10])
    offset = sum(b % 8 for b in h1[10:20])
    sliced = _MAGIC_G[offset : offset + length]
    return hashlib.sha1(pw + sliced + user).hexdigest().upper() == want
