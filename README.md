# Saperlipopette

Offline toolkit to exploit a SAP **USR02** table retrieved during an **authorized** SAP pentest:
snapshot tracking, hash roles per `CODVN`, cracking workflow, rights cross-check and reporting.

Repository: <https://gitlab.com/Soldat-Ryan/saperlipopette>

> **Reference docs** — [`RULES.md`](RULES.md): how the tool reads and classifies a USR02 table
> (CODVN, hash roles, statuses, compromise logic, findings, data-integrity rules).
> [`docs/INVARIANTS.md`](docs/INVARIANTS.md): the guarantees the tool must always uphold.

> Status: **v2**. Workspaces + USR02 import with diff, hash export, potfiles, wordlists, USH02,
> SUIM, exploitability, score, Excel/HTML reports and findings are done. The USH02 and
> policy-parameter parsers await confirmation against a real export. The previous single-file script
> is kept in `legacy/` (git-ignored) for reference.

## What it is — and what it isn't

Saperlipopette is an **analysis and triage** tool for the credential side of a SAP pentest, not an
attack framework. It never touches a live system: it works entirely from a **USR02 export** you
already obtained — that export is its one prerequisite. It classifies the password hashes, drives the
offline cracking workflow, and ranks the results so you know **which cracked accounts are worth
using**: those that hold the transactions and authorizations that let you pivot further into the
landscape. Actually logging on and running those transactions stays in your hands.

Typical use: you have a USR02 dump (optionally USH02, SUIM, profile parameters) from an authorized
engagement and you want to get from "a few thousand rows" to "these N accounts are cracked, usable,
and sit on critical transactions" — with an evidence trail and a report to hand over.

### Still useful when the landscape uses SSO

SSO changes *how* users authenticate, not whether USR02 exists. In practice the password hash is
usually **still present** for most accounts (SSO bolted on top, a fallback kept enabled), and the SAP
kernel keeps accepting password logon over **SAP GUI and RFC** even when the portal enforces SSO — so
a cracked USR02 hash can bypass SSO entirely. The tool makes that gap measurable: which accounts
still hold a live, crackable hash; which genuinely have password logon disabled (`CODVN X`, or
`DISABLE_PASSWORD_LOGON` / `login/disable_password_logon` via the imported policy); and which
technical / RFC accounts — almost always password-based — stay exploitable. It does **not** read the
SSO configuration itself (external-identity mappings live in other tables); it answers the pentest
question: *what is still attackable by password despite SSO.*

### Hash handling, downward compatibility, and cracking

This is where the tool earns its keep. A USR02 row often carries **several** password hashes — a
legacy `BCODE` (MD5, upper-cased, truncated to 8 chars), a `PASSCODE` (SHA-1), a modern salted
`PWDSALTEDHASH` (iSSHA-1/512) — plus history (`USH02`, `OCOD*`). Saperlipopette classifies each by
`CODVN` and by **role**: the hash the kernel actually checks at logon, a weaker hash of the *same*
password (an escalation shortcut), and stale / history hashes worth cracking anyway. See
[`RULES.md`](RULES.md) for the full classification.

**Downward compatibility is the lever.** When `login/password_downwards_compatibility` is left > 0,
the kernel still accepts the old `BCODE` / `PASSCODE` at logon even when a strong salted hash also
exists — so you crack the *weak, fast* hash (MD5, case-insensitive, 8 characters) and log in anyway.
The tool flags **legacy-only** accounts and tunes each finding to the actual parameter value
(`0` = legacy not usable for logon, unset = unknown, `> 0` = legacy still live).

It also removes the cracking busywork:

- exports hashes split by kind and role, with **ready-to-run hashcat / john commands** and the
  correct modes and formats (`7700` / `7800` / `10300` / `35000`, `sapb` / `sapg` / `saph`);
- **consolidates across clients and roles** into one file per hash type — crack once, and every
  account that shares a hash is attributed automatically (cracks are matched by hash value, so
  re-importing a potfile is lossless);
- flags hashes that **cannot be exported safely** (a `BCODE` / `PASSCODE` salted with a BNAME that is
  unusable as a salt), so you handle them deliberately instead of silently missing them;
- turns a cracked, case-insensitive `BCODE` into the **full, case-correct password**
  (`wordlist escalate`), and feeds potfiles back so results stay in sync.

## Legal and ethical use

**Saperlipopette is for authorized security testing only.** It is built to analyze a SAP `USR02`
table that you are **explicitly permitted** to assess — a signed penetration-test engagement, a bug
bounty within its scope, a lab you own, or a CTF. Using it against systems or data you are not
authorized to test is illegal in most jurisdictions and is not a supported use case.

The tool processes real credential material (password hashes, and cracked passwords in clear). You
are responsible for handling that data lawfully: keep workspaces, wordlists, potfiles and reports on
controlled storage and destroy them at the end of the engagement. The software is provided **as is,
without warranty**; the authors accept no liability for misuse or for any damage caused by its use.
See [`SECURITY.md`](SECURITY.md).

## Install

Python ≥ 3.11, macOS or Linux, 100 % offline once installed.

```sh
git clone git@gitlab.com:Soldat-Ryan/saperlipopette.git
cd saperlipopette
pipx install .               # recommended — isolated CLI install
# or, if you use uv:
uv tool install .
```

For development, use uv (it manages the project and the committed `uv.lock`):

```sh
uv sync                      # installs dev tools too; then: uv run pytest / uv run ruff check
```

Dependencies: `typer`, `rich` (dev: `pytest`, `ruff`).

### Shell completion

Tab-complete commands and options in bash, zsh or fish:

```sh
saperlipopette --install-completion    # then restart your shell
```

## Quick start

```sh
saperlipopette workspace create acme                  # one workspace = one client
export SAPERLIPOPETTE_WORKSPACE=acme                  # or -w acme on every command

saperlipopette import usr02 PRD-SE17-USR02.txt --sid PRD --dry-run   # parse + diff, write nothing
saperlipopette import usr02 PRD-SE17-USR02.txt --sid PRD             # asks for confirmation
saperlipopette import usr02 USR02_SE16N.txt --sid QAS --mandant 100 --yes

saperlipopette stats
saperlipopette users --sid PRD --active-only --dialog-only
saperlipopette users --status password_disabled
saperlipopette diff --sid PRD --mandant 310            # last two snapshots
```

## Commands

| Command | Purpose |
|---|---|
| `workspace create\|list\|use\|info\|delete [<name>] [--yes]` | Manage workspaces. `use <name>` sets the active one (`./workspaces/.current`); `delete` removes the `.db` **and** its output folder — irreversible. |
| `import auto <file>... [--sid] [--mandant] [--format auto] [--force]` | Import many files at once, type auto-detected (USR02/USH02/SUIM/params); SID and client resolved per file, asked when missing. |
| `import usr02 <file> --sid SID [--mandant 100] [--label prod] [--format auto] [--dry-run] [--yes] [--force]` | Import a USR02 export, one snapshot per client. |
| `import ush02 <file> --sid SID [--mandant 100] [--label]` | Import USH02 (password change history); previous hashes become `history`. |
| `import suim <file>... [--sid] [--mandant] [--label]` | Import SUIM exports (users authorized for a transaction). |
| `import params <file> --sid SID [--label]` | Import password-policy parameters (RZ11/RSPARAM, experimental). |
| `potfile [<file>...] [--format auto\|hashcat\|john]` | Import hashcat/john potfiles; with no path, the standard hashcat/john potfiles found on the system. Cracks stored by hash value. |
| `hashes export [--tool hashcat\|john\|both] [--sid] [--mandant] [--role R]...` | Export uncracked hashes, one file per kind/variant/role, with suggested commands. |
| `wordlist cracked\|escalate\|context\|defaults [--sid] [--role R]... [--user-passwords] [--hide-pwd]` | Generate wordlists. |
| `report excel\|html [--output] [--sid] [--mandant] [--hide-pwd]` | Generate the Excel or standalone HTML report. |
| `users [--sid] [--mandant] [--active-only] [--dialog-only] [--pwned-only] [--status S]... [--suspicious-names] [--anomalies] [--unsafe-salt] [--user U]... [--hide-pwd] [--limit N]` | Accounts of the current snapshots with anomalies, status, lock, validity and reason (look-alikes first). |
| `stats [--sid] [--mandant]` | Counters per system/client: statuses, CODVN, user types, hashes per kind/variant/role, and accounts per **exact hash combination**. |
| `diff --sid SID --mandant 100 [--label] [--from ID --to ID]` | Diff two snapshots (default: last two). |

Global option: `--workspace/-w <name or path.db>` (env `SAPERLIPOPETTE_WORKSPACE`). Without it, the
active workspace set by `workspace use` (`./workspaces/.current`) is used, else the only one present
in `./workspaces/`.

See [`RULES.md`](RULES.md) for what the statuses, CODVN, roles and findings mean.

**Bulk import.** `import auto` takes many files (`import auto exports/*`) and auto-detects each
type. A batch may mix systems (prod, preprod, dev): the SID is read from a SUIM/params header when
present, and asked per file otherwise (USR02/USH02 do not carry it); exports with no MANDT (SE16N)
are asked for the client. A non-interactive run errors on a missing SID/client instead of prompting.

## Supported exports

The format is **auto-detected** (`--format` forces it). Encoding is detected (UTF-8 with or without
BOM, UTF-16, cp1252/latin-1), CRLF and LF both work. Columns are always mapped **by name**, never by
position: technical names (`BNAME`), names truncated by SE17 (`PWDST` → `PWDSTATE`) or GUI labels
(EN verified, FR best effort; see `columns.py` to add labels or another language).

> **Export every column.** Because columns are matched by name, the export must contain the **full
> column set** — do not deselect columns in SE16/SE16N/SE17. An export with columns removed, or whose
> header language is not recognized, is out of scope for now and fails with a clear error rather than
> guessing. (Planned later: a structure-based fallback for unknown languages, and a direct USR02
> export from the database.)

| Format | How to export | Notes |
|---|---|---|
| `se16` | SE16 → USR02 → *Download* → *Unconverted* | `MANDT` present, 44 or 45 columns. |
| `se16n` | SE16N → USR02 → export as text | Labels instead of technical names, **no `MANDT`** → `--mandant` required. |
| `se17` | SE17 → USR02 → *System > List > Save > Local file > Unconverted* | Each record printed on 5 blocks, header announces the number of entries (checked). |
| `se17-tsv` | Same, *Text with tabs* | Tabs are padding; handled per block. |
| `csv` | Any `;` (or `,`) separated export with a header row | Header row must contain `BNAME` (or a known label). |

**Client (mandant)**: read from the file when `MANDT` exists (a file with several clients gives one
snapshot per client; `--mandant` keeps only one). Without `MANDT`, `--mandant` is mandatory.
Nothing is ever deduced from the file name.

### Producing the exports

- **USR02** / **USH02** (logon records / their change history): SE16 or SE17 on the table, then
  download the list. USH02 is imported with `import ush02`; its hashes become `history`.
- **Password policy** (`import params`): run report **RSPARAM** (or **RSPFPAR**) via SA38 — or read
  the values in RZ11 — and export the list.
- **Format:** each of these supports **Unconverted** and **Text with tabs** — **prefer Unconverted**,
  it is the most robust.

Real exports are messy — corrupted `BNAME`s, look-alike accounts, out-of-domain field values. The
parser never crashes and surfaces each of these as a pentest signal; see
[`RULES.md` §10 *Data integrity*](RULES.md#10-data-integrity).

## Cracking workflow

```sh
saperlipopette import usr02 PRD-SE17-USR02.txt --sid PRD --yes
saperlipopette hashes export --sid PRD            # -> workspaces/<ws>/PRD/hashes/ (clients merged)
# crack with the suggested commands, then:
saperlipopette potfile ~/.local/share/hashcat/hashcat.potfile john.pot
saperlipopette users --sid PRD --pwned-only
saperlipopette wordlist cracked --sid PRD         # feed back as a wordlist
saperlipopette wordlist escalate --sid PRD        # BCODE partials -> case variants (+ rules)
```

- **Consolidated per SID** — clients (mandants) and roles are merged, because cracks are matched
  back by hash value so nothing is lost. **BCODE/PASSCODE**: one file per tool (the BNAME is the
  salt). **PWDSALTEDHASH**: one file per variant, shared by hashcat and john (the salt is embedded).
  `--role reference` restricts to the reference hashes when you want to prioritize.
- **Modes**: BCODE → hashcat `7700` / john `sapb` (`7701` for a partial RFC_READ_TABLE hash);
  PASSCODE → `7800` / `sapg` (`7801` partial); PWDSALTEDHASH `{x-issha,1024}` → `10300` / `saph`;
  `{x-isSHA512,15000}` → hashcat `35000` (recent build required) / john `saph`. Suggested commands
  are printed after the export.
- **The BNAME is the salt** for BCODE and PASSCODE, so a name that is not plain ASCII, or that
  contains `$` or `:`, cannot be expressed in a hash line (the SAP code-page salt would differ from
  the file's UTF-8 bytes): those hashes are **not exported** and reported — handle them by hand.
  PWDSALTEDHASH embeds its own salt, so the name never matters there.
- **Cracks are bound to the hash value**, not to a snapshot: a crack stays valid across re-imports as
  long as the hash is unchanged. Potfiles from hashcat and john are auto-detected, `$HEX[..]`
  passwords decoded, unrecognized lines counted and ignored (never a crash).
- **Default passwords are found offline at import** (SAP\*, DDIC, SAPCPIC, TMSADM, EARLYWATCH…): those
  accounts show as `cracked`/`exploitable` with no cracking, are marked `(default)` in `users`, and the
  import prints how many match a known default.

Wordlists (`wordlist <kind>`, deduplicated, under `workspaces/<ws>/wordlists/`):
`cracked` (every cracked password, old ones included), `escalate` (case variants of partial BCODE
cracks + a `.rules` file; PASSCODE cracks as PWDSALTEDHASH candidates), `context` (from an optional
`context.toml`), `defaults` (public SAP default passwords). `--user-passwords` also writes a
`SID<TAB>client<TAB>BNAME<TAB>password` file. Status semantics (`cracked`/`partial`/`to_crack`…) are
in [`RULES.md` §3](RULES.md#3-account-status).

## Rights and reports

```sh
saperlipopette import suim DEV-SM49-users.txt DEV-SE16-users.txt   # SID/client from the header
saperlipopette report excel --sid DEV        # styled workbook + charts
saperlipopette report html  --sid DEV        # standalone offline page
```

- **SUIM** proves `S_TCODE` only (not the real authorization object); the header is checked against
  the targeted system. A built-in critical-transaction referential (editable, example in
  `data/critical_tcodes.toml`; override with `--critical-tcodes`) drives the priority score. Details
  in [`RULES.md` §8](RULES.md#8-rights-suim--scope-and-limits).
- **`report excel`** keeps the styled `{SID}-{MANDT}` detail sheet and adds `Summary` (multi-system,
  native bar/pie charts), `CODVN` (with the hash-combination table), `Critical rights` (compromised ×
  critical-tcode matrix) and `Findings`. **`report html`** is a single self-contained offline page (inline CSS, SVG charts, a nav
  menu, click-to-copy logins/commands; no CDN, minimal JS used only for copy). Use `report html --split` for very large landscapes (one page per SID/client; past ~10k accounts the Excel report is a better fit), and `report html --since YYYY-MM-DD` to flag accounts cracked since that date as **NEW**. Each finding references the relevant page of the OWASP SAP Pentest Playbook (as text in the offline HTML report, and as a clickable link in the Excel `Findings` sheet).

## Workspaces and snapshots

- One workspace = one client = one SQLite file (`./workspaces/<name>.db`). Generated files go to
  `./workspaces/<name>/<SID>-<MANDT>/`. **End of engagement: delete both.**
- A workspace holds several **systems** (SID + optional `--label`), several **clients** and
  timestamped **snapshots**.
- Every import computes a SHA-256 of the file and of the normalized rows (so an SE16, SE16N or SE17
  export of the same data has the same fingerprint): an identical snapshot is skipped unless
  `--force`; otherwise the diff with the previous snapshot is shown **before writing** (added/removed
  accounts, hash changed = password changed, `UFLAG`, validity, `CODVN`, last logon), then
  confirmation (`--yes` non-interactive, `--dry-run` for the diff only).
- Cracked passwords are stored **in clear** (pentest tool, assumed) and bound to the **hash value**.
  `--hide-pwd` masks them on display and in exports.

## Development

```sh
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest
python tests/fixtures/synth.py     # regenerate the synthetic fixtures
```

- Tests only use **synthetic fixtures** (`tests/fixtures/`): same layouts as real exports, fake
  names, fake hashes (deterministic digests, not real SAP hashes), including a garbage account name.
- Real client data (`SAMPLES/`, `workspaces/`, potfiles, reports) is git-ignored and must never be
  committed. Local smoke tests on real samples live in `local/` (git-ignored too).
- Core modules (`parsers`, `records`, `hashes`, `importer`, `queries`) only use the standard library;
  `typer`/`rich` are confined to `cli.py`/`render.py`, `openpyxl` to `reports/excel.py`.

## Legacy

`legacy/saperlipopette.py` is the previous single-file script. v2 covers its features and more. The
folder is git-ignored and kept locally only for reference — delete it (`rm -r legacy/`) once you no
longer need it.

## License

**MIT** — see [`LICENSE`](LICENSE). Provenance of the SAP hash algorithms and their constants
(hashcat, John the Ripper, SAP documentation): see [`CREDITS.md`](CREDITS.md).
