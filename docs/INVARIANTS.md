# Saperlipopette — Primordial rules (invariants)

Guarantees the tool must always uphold, derived from the project brief and the decisions made while
building it. Each is written as a testable statement. Status: **[OK]** enforced & covered by tests ·
**[PARTIAL]** enforced but incomplete · **[TODO]** agreed rule, not yet implemented.

## 1. Operational safety (real pentest data)

- **R1 [OK]** A full hash is never printed in conversation/logs; always masked (`<HEX>`,
  `{x-issha, 1024}<B64>`).
- **R2 [OK]** `SAMPLES/` and any real data are never committed/pushed. Tests use synthetic fixtures;
  real samples are for local, unversioned smoke tests only.
- **R3 [OK]** Nothing is ever inferred from a file *name* (a file labelled `Mandant000` may hold
  client 005). Only file *content* is authoritative.
- **R4 [OK]** 100% offline: no network dependency at runtime.
- **R5 [OK]** Cracked passwords are stored in clear (assumed); `--hide-pwd` masks them in every view
  and export.

## 2. Parsing integrity — no presumption

- **R6 [OK]** Columns are resolved by **name**, never by fixed position. FR + EN labels and technical
  names map to the same canonical field; DE extends via the same table.
- **R7 [DOCUMENTED LIMIT] All columns must be exported.** The parser maps columns by name across the
  full canonical set, so an export **must include every column** (do not deselect columns in
  SE16/SE16N/SE17). An export with columns removed, or whose header language is unknown, is out of
  scope for now and should fail clearly rather than guess. Two future enhancements are recorded, not
  built: (a) a language-independent fallback that resolves the layout from structure (the column set
  and order are invariant across languages) when labels are unrecognized; (b) a direct USR02 export
  from the database, bypassing the GUI list format entirely.
- **R8 [OK]** Per-column margin is measured **on the data**, so a genuine leading space or control
  character in a BNAME is preserved (precious as a pentest signal, e.g. `"DDIC"` vs `" DDIC"`).
  Look-alike / homoglyph / invisible-char accounts are surfaced, never silently normalized.
- **R9 [OK]** A malformed export never crashes parsing: rows are repaired where possible, otherwise
  skipped and counted; counts are reported. Line splitting tolerates embedded control chars.
- **R10 [OK]** Format is auto-detected per file (USR02: SE16 / SE16N / SE17 / SE16-TSV / SE17-TSV /
  CSV; SUIM: users-per-tcode / tcodes-per-user; params); `--format` forces it. Detection relies on
  structure + metadata, not on the filename, and USR02 is never mistaken for SUIM.
- **R11 [OK]** Reference counts are matched exactly: the number of accounts parsed equals the count
  announced in the export header (SE17) on every reference sample; any discrepancy is explained, not
  hidden.

## 3. Client (mandant) & system (SID) provenance

- **R12 [OK]** The client is read from the data (USR02/USH02 `MANDT` column) or the SUIM header.
  When the export omits it (SE16N, or any export with the column deselected), `--mandant` is
  **required** with an explicit error — never guessed.
- **R13 [OK]** The SID is not stored in USR02/USH02; it is taken from `--sid`, or inferred from a
  SUIM header / params `DIR` path in the same batch. Params are system-wide (no client).

## 4. Hash logic & compromise — the core, without generalization

- **R14 [OK]** `CODVN` decides the reference hash (A–E→BCODE, F→PASSCODE, G→PASSCODE, H→PWDSALTEDHASH,
  I→PWDSALTEDHASH, X→none). Status is computed from the reference, never from the account name.
- **R15 [OK] Compromise is proven, never presumed.** An account counts as compromised only when *its
  own* password is actually known — a real hash match (potfile crack or offline default-password
  verification), not because it is a standard account or has a weak hash. This must hold for **every**
  hash-format combination, with no special-casing:
  - BCODE only (CODVN A/B/D/E) → compromised if the BCODE matches;
  - BCODE + PASSCODE, no PWDSALTEDHASH (CODVN G) → compromised if the reference (PASSCODE) matches;
  - BCODE + PASSCODE + PWDSALTEDHASH (CODVN I) → compromised if PWDSALTEDHASH matches;
  - PWDSALTEDHASH only (CODVN H) → compromised if it matches;
  - PASSCODE only (CODVN F) → compromised if it matches.
- **R16 [OK]** Offline verification exists and is validated by a known-answer vector for **every**
  scheme (BCODE/CODVN B, PASSCODE/CODVN F-G, iSSHA-1, iSSHA-512). A crypto routine is never shipped
  without a KAT — a wrong implementation would cause silent false negatives.
- **R17 [OK]** A default password is a known password: a default-password account is `cracked` →
  `exploitable` and flows into status, pie, stats, score and `compromised_critical` automatically.
- **R18 [OK]** Only current hashes (slot 0) decide the current password; `partial` = only the BCODE
  (first 8 chars) is known while the reference is stronger. OCOD/USH02 history hashes are *previous*
  passwords — cracked for wordlists, but they never mark the account `cracked`. Each hash is
  re-verified with its own algorithm, so a stale BCODE from an old password is not a false positive.
- **R19 [OK] Hash-format composition statistics.** Accounts are grouped by the **exact combination**
  of current hashes they hold — any combination, not just the CODVN-canonical ones (so a
  `BCODE+PWDSALTEDHASH` or `PWDSALTEDHASH`-only account is counted as such). History (OCOD/USH02)
  slots are excluded. Surfaced in `stats`, the Excel CODVN sheet and the HTML report.

## 5. Account state & usability

- **R20 [OK]** Exploitable = not locked + within validity + type ≠ L + CODVN ≠ X + password known.
  Every non-exploitable account shows the reason (`locked (64: admin)`, `expired`, `reference user`,
  `password logon disabled (CODVN X)`…). A type-C account is RFC-only, flagged as such.
- **R21 [OK]** CODVN X (password logon disabled) is visible everywhere: users column, `--status`
  filter, Excel/HTML, a dedicated counter, and the README.
- **R22 [OK] Password-policy usability.** Per account, the tool flags — as a *possibility*, never an
  assertion — that the policy may make it unusable even when it is neither locked nor expired:
  legacy-only hash with `login/password_downwards_compatibility=0`; password past
  `login/password_expiration_time`; initial/productive password idle past
  `login/password_max_idle_initial`/`_productive`. Each note names the parameter it rests on; nothing
  is produced when the params were not imported. Surfaced via the `policy_unusable` finding and
  `UserView.policy_notes`.

## 6. Consistency & traceability

- **R23 [OK]** SUIM import checks coherence: SID/mandant vs the targeted system (warn on mismatch),
  and rows read vs the announced count.
- **R24 [OK]** Cracks are keyed by hash value, independent of snapshots: a crack stays valid across
  imports while the hash is unchanged.
- **R25 [OK]** Import is non-destructive and auditable: SHA-256 fingerprint, identical-snapshot
  detection (refused without `--force`), diff before write, `--dry-run`/`--yes`.
- **R26 [OK]** Quality gates: `ruff`, `pytest`, type hints. Findings and stats are reproducible and
  masked when shown.

---

### Open items (agreed, not yet built)

- **R7a** language-independent (structure-based) format recognition fallback, for exports whose
  header language is unknown.
- **R7b** direct USR02 export from the database (bypassing the SE16/SE17 GUI list format).
