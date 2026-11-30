# Saperlipopette — rules & interpretation

How the tool reads a SAP **USR02** table and classifies each account: which hash is authoritative,
when an account counts as compromised, what each status and state means, and how the reports are
built. This is the reference companion to [`README.md`](README.md) (installation and usage) and
[`docs/INVARIANTS.md`](docs/INVARIANTS.md) (the guarantees the tool must always uphold).

Everything here is derived from `CODVN` logic and file **content** only — nothing is ever deduced
from a file name, and nothing is presumed from an account's name.

---

## 1. CODVN, reference hash and hash roles

`CODVN` (code version) tells which hash the kernel checks at logon — the **reference**:

| CODVN | Hashes present | Reference |
|---|---|---|
| A, B, C, D, E | BCODE | BCODE (only B is guaranteed in hashcat 7700; A/C/D/E are legacy variants) |
| F | PASSCODE | PASSCODE |
| G | BCODE + PASSCODE | PASSCODE |
| H | PWDSALTEDHASH | PWDSALTEDHASH |
| I | BCODE + PASSCODE + PWDSALTEDHASH (same password) | PWDSALTEDHASH |
| X | none | — password logon disabled: SSO/SNC/certificate only |

Every hash gets a **role**, independent of the account name:

| Role | Meaning |
|---|---|
| `reference` | The hash checked at logon. |
| `support` | Weaker hash of the same password, consistent with CODVN (BCODE in G/I, PASSCODE in I): escalation path. |
| `stale` | Present but **inconsistent** with CODVN (e.g. a BCODE left in a CODVN H account): an **old** password. Still worth cracking for wordlists. |
| `history` | `OCOD1..5` (BCODE of the 5 previous passwords, dates in `BCDA1..5`) and USH02: previous passwords, cheap to crack, reveal rotation patterns. |
| `empty` | The reference column is empty. |

PWDSALTEDHASH variants are named from their prefix: `{x-issha, 1024}` → `x-issha-1024`
(hashcat 10300), `{x-isSHA512, 15000}` → `x-issha512-15000` (hashcat 35000); any other
`{x-is…, N}` is parsed generically.

---

## 2. Compromise is proven, never presumed

An account counts as **compromised only when its *own* password is actually known** — a real hash
match (a potfile crack or an offline default-password verification), **never** because it is a
standard account or merely has a weak hash. This holds for **every** hash-format combination, with
no special-casing:

- BCODE only (CODVN A/B/D/E) → compromised if the BCODE matches;
- BCODE + PASSCODE, no PWDSALTEDHASH (CODVN G) → compromised if the reference (PASSCODE) matches;
- BCODE + PASSCODE + PWDSALTEDHASH (CODVN I) → compromised if PWDSALTEDHASH matches;
- PWDSALTEDHASH only (CODVN H) → compromised if it matches;
- PASSCODE only (CODVN F) → compromised if it matches.

Two consequences:

- **A default password is a known password.** A default-password account (verified offline against
  its own hash) becomes `cracked` → `exploitable` and flows into status, pie, stats, score and the
  compromised-critical set automatically.
- **Only current hashes (slot 0) decide the current password.** `OCOD`/USH02 history hashes are
  *previous* passwords — cracked for wordlists, but they never mark the account `cracked`. Each hash
  is re-verified with its own algorithm, so a stale BCODE from an old password is not a false
  positive.

Offline verification exists and is validated by a known-answer vector for **every** scheme
(BCODE/CODVN B, PASSCODE/CODVN F–G, iSSHA-1, iSSHA-512): a crypto routine is never shipped without a
KAT, because a wrong implementation would cause silent false negatives.

---

## 3. Account status

| Status | Meaning |
|---|---|
| `cracked` | Reference hash cracked. In CODVN G the PASSCODE **is** the reference, so cracking it counts. In CODVN I the reference is PWDSALTEDHASH: a support-PASSCODE crack alone is a `partial` lead, not `cracked` (proven, never presumed — let hashcat/john confirm it on the PWDSALTEDHASH). |
| `partial` | A lead toward the reference, not yet proven: either the BCODE is cracked (first 8 chars known, uppercase → escalate), or (CODVN I) the support PASSCODE is cracked (the exact candidate is known, case-sensitive) → re-crack the PWDSALTEDHASH with it. |
| `to_crack` | Reference hash present, not cracked. |
| `password_disabled` | CODVN X: logon through SSO/SNC/certificate only. Nothing to crack; **not usable with a password even if active**. Visible in `users` (CODVN and Reason columns), `--status password_disabled` and `stats`. |
| `no hash` | No usable hash. |

A cracked `stale` or `history` hash never makes an account `cracked`: it feeds the wordlists.

### Status transitions (cracking)

- `cracked`: the reference hash is cracked. CODVN G's reference is the PASSCODE, so cracking it
  counts; CODVN I's reference is the PWDSALTEDHASH, so a support-PASSCODE crack alone does **not**
  count (see `partial`) — the account is cracked once hashcat/john actually crack the PWDSALTEDHASH.
- `partial`: a lead toward the reference. Either the BCODE is cracked (first 8 chars, uppercase) —
  `wordlist escalate` expands them to all case variants plus a hashcat rules file to go past 8
  characters — or (CODVN I) the support PASSCODE is cracked, giving the exact candidate; `wordlist
  escalate` re-emits it so you can crack the PWDSALTEDHASH and reach `cracked`.
- A cracked `stale` or `history` hash is an **old** password: it feeds `wordlist cracked`
  (filterable with `--role`) but **never** flips the account to `cracked`.

---

## 4. Account state (lock, validity, type)

- `UFLAG` lock bits (cumulative): `32` locked by the CUA central admin, `64` locked by an admin,
  `128` locked after failed logons (`192` = admin + failed logons). `LOCNT` = failed logon counter.
- Validity: `GLTGV ≤ today ≤ GLTGB` (empty dates = unbounded). Outside: `not yet valid` / `expired`.
- `USTYP`: `A` Dialog, `B` System, `C` Communication (RFC only), `S` Service, `L` Reference (no logon).
- Other useful columns: `PWDSTATE` (0 can be changed, 1 initial – must be changed, 2 expired – must
  be changed, 3 must be changed (stricter rules), 254/255 cannot be changed), `PWDINITIAL`
  (0 undetermined, 1 initial, 2 productive), `TRDAT` (last logon), `PWDCHGDATE`.

---

## 5. Exploitability and priority score

- **Usable** = not locked + within validity + type ≠ L + CODVN ≠ X. **Exploitable** adds a known
  password. Type **B (System)** and **C (Communication)** are usable over **RFC only**
  (flagged `rfc_only`), not for dialog logon.
- Every non-exploitable account shows the **reason**: `password logon disabled (CODVN X)`,
  `locked (64: admin)`, `expired`, `not yet valid`, `reference user`.
- **Priority score** (weights in the critical-tcode referential):
  `max critical severity × account type × password-known × exploitable`, so a cracked dialog admin
  authorized for SM49 ranks first. All dates (validity, expiry, inactivity) are computed against a
  reference date you can set.

---

## 6. Password-policy usability

Per account, the tool flags — **as a *possibility*, never an assertion** — that the policy may make
an account unusable even when it is neither locked nor expired:

- a legacy-only hash with `login/password_downwards_compatibility=0`;
- a password past `login/password_expiration_time`;
- an initial/productive password idle past `login/password_max_idle_initial` /
  `login/password_max_idle_productive`.

Each note **names the parameter it rests on**, and nothing is produced when the parameters were not
imported (`import params`). Surfaced via the `policy_unusable` finding and the account's policy
notes. This explains the "neither locked nor expired but KO" case.

---

## 7. Hash-format composition (stats)

Accounts are grouped by the **exact combination** of current hashes they hold — *any* combination,
not just the CODVN-canonical ones. A `BCODE+PWDSALTEDHASH` or a `PWDSALTEDHASH`-only account is
counted as such, with no presumption from `CODVN`. History (`OCOD`/USH02) slots are excluded.
Surfaced in `stats`, the Excel `CODVN` sheet and the HTML report, so you can see at a glance how
many accounts still carry a crackable legacy hash.

---

## 8. Rights (SUIM) — scope and limits

- `import suim` reads SUIM exports "by transaction" (the users authorized for a given tcode). SID,
  client, transaction and the announced count are read from the **header** (never the file name)
  and checked: a mismatch between the announced count and the rows read, or against the targeted
  system, is a warning. Each `(user, tcode)` is cross-referenced with the current USR02 snapshot.
- **Limit:** SUIM "by transaction" only proves `S_TCODE`, **not** the real authorization object. An
  account listed for SE16 holds the tcode, which is not the same as holding `S_TABU_DIS` for a given
  table. Treat it as a strong lead, not a proof.
- **Critical transactions**: a built-in referential (editable; example in `data/critical_tcodes.toml`)
  with a severity, impact and auth objects per tcode (SM49/SM69, SE38/SA38/SE80/SE37,
  SE16/SE16N/SE17, SU01/SU10/PFCG, SM59, STMS, SM36/SM37, RZ10/RZ11). Override with
  `--critical-tcodes <file>`.

---

## 9. Findings

- compromised accounts with critical tcodes;
- standard accounts active or cracked (`SAP*`, `DDIC`, `SAPCPIC`, `TMSADM`, `EARLYWATCH`…);
- accounts still on a BCODE/PASSCODE reference hash (downward compatibility);
- reused passwords, across accounts and across SIDs;
- inactive and never-logged-on accounts;
- look-alike accounts and corrupted names;
- accounts possibly unusable by policy (see §6).

---

## 10. Data integrity

### Corrupted account names

Real exports contain garbage `BNAME`s made of random bytes: control characters (NUL, CR, TAB, VT,
FF, FS…), the column separator (`|`, TAB, `;`) and possibly line feeds. They never break parsing:

- lines are split on `\n` only (never `splitlines()`), a trailing CR is dropped only in CRLF files;
- a record with too many cells is repaired by merging the surplus into the free-text column (BNAME
  first, then ANAME, CLASS…) that makes every typed column valid (client, dates, numbers, hashes);
- a record cut by a line feed is joined back with the following line(s);
- invalid UTF-8 bytes are kept as `\xNN` escapes instead of switching the whole file to cp1252;
- a record that still cannot be read is skipped with a warning, never a crash; the total is checked
  against the count announced in the header (SE17).

Names are **displayed escaped** (`\x1c`) but **stored unchanged**. The import reports how many
records were repaired and how many names contain control characters — worth a look (mass creation,
broken interface, tampering).

### Look-alike accounts

A **leading** space is part of a SAP user name (`" GI42392"` and `"GI42392"` are two accounts, each
with its own password); **trailing** spaces are not (CHAR fields are right-padded). More generally,
two names that *read* the same are flagged as look-alikes: leading or unicode spaces, invisible
characters (zero-width…), lower case (SU01 never produces it), Cyrillic/Greek homoglyphs. Shown
first and in red at import, in `users` (`Anomalies` column, `--suspicious-names`) and counted in
`stats`. In a pentest, a look-alike is a strong lead (hidden account). Names are quoted in findings
so the difference is visible: `"DDIC"` vs `" DDIC"`.

### Field anomalies

Parsers never trust a fixed layout: for each column the layout margin is **measured on the data**
(most common number of leading spaces, cross-checked with the header) and only that margin is
removed, so a value that really starts with a space keeps it. Typed fields (`CODVN`, dates,
hashes…) are interpreted leniently **and** every oddity is recorded per account: leading space,
control/invisible characters, invalid format, out-of-domain value (unknown `CODVN`/`USTYP`, unknown
`UFLAG` bits, `GLTGV` after `GLTGB`, malformed `PWDSALTEDHASH`). SAP never writes such values
itself: they point to direct DB writes, broken interfaces or tampering. See `users --anomalies` and
the *Field anomalies* table of `stats`.

### Duplicate accounts

`(MANDT, BNAME)` is the USR02 primary key, so a true duplicate means a corrupted export. As a safety
net, the row is kept and renamed `NAME [dup 2]` with a warning.

---

## 11. Reading the stats — an example

Without any filter, `stats` might show:

- 37 users with cracked passwords out of 24985
  - 33 BCODE cracked out of 100
  - 32 PASSCODE cracked out of 127
  - 5 X-ISSHA cracked out of 24855

With `--pwned-only`:

- 37 users with cracked passwords out of 37
  - **29** BCODE cracked out of 100
  - 32 PASSCODE cracked out of 127
  - 5 X-ISSHA cracked out of 24855

The 4 extra BCODEs cracked in the first view are **support/stale** hashes: the BCODE matched, but
the account's *reference* password (PASSCODE or PWDSALTEDHASH) was **not** cracked, so those
accounts are not counted as compromised. That is the "proven, never presumed" rule (§2) in action:
a cracked BCODE gives you the first 8 uppercase characters (a `partial` → escalation lead), not the
account's current password.
