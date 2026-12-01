Saperlipopette

Offline toolkit to exploit a SAP **USR02** table retrieved during an **authorized** SAP pentest:
snapshot tracking, hash roles per `CODVN`, cracking workflow, rights cross-check and reporting.

<p align="center">
  <img src="https://github.com/user-attachments/assets/b6ea9dd1-bed4-4e7d-a192-af45f41c4902" alt="Saperlipopette demo — import, crack, escalate, report" width="800">
</p>

Repository: <https://github.com/Soldat-Ryan/Saperlipopette>

> **Docs** — the full manual lives in [`docs/`](docs/) (commands, exports, cracking, reports).
> [`RULES.md`](RULES.md) explains how a USR02 table is read and classified (CODVN, roles, statuses,
> findings); [`docs/INVARIANTS.md`](docs/INVARIANTS.md) lists the guarantees the tool upholds.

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
git clone https://github.com/Soldat-Ryan/Saperlipopette.git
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

### Try it on the bundled demo data

Fully synthetic sample data ships in [`demo/`](demo/) — clone the repo and run the whole flow end to end:

```sh
saperlipopette workspace create dmo-demo                      # create + activate a workspace
saperlipopette import usr02 demo/DMO-100-SE16-USR02.txt --sid DMO --yes
saperlipopette import auto  demo/DMO-300-SE16N-USR02.txt --sid DMO   # type + format auto-detected (asks for the client: 300)

saperlipopette users                                         # status, lock, validity and the reason per account
saperlipopette stats                                         # which hashes each account holds

saperlipopette hashes export --tool both                     # hash files + ready hashcat / john commands
# crack the exported hashes (wordlist: demo/demo.wordlist), then feed the potfile back:
saperlipopette potfile                                       # reports exactly which accounts it just cracked
saperlipopette users --status cracked -s partial --hide-pwd  # cracked (proven) + partial leads, masked

saperlipopette wordlist escalate                             # reuse cracked BCODE/PASSCODE to attack PWDSALTEDHASH
# crack again with the printed command, then re-import — a partial flips to fully cracked:
saperlipopette potfile

saperlipopette import params demo/DMO-RSPARAM.txt --sid DMO  # password policy (RSPARAM)
saperlipopette import suim   --sid DMO demo/DMO-SUIM-*.txt   # critical rights (SUIM)
saperlipopette findings                                      # every finding in one place (--format json|csv to export)
saperlipopette report html  --output dmo-report.html         # self-contained offline report (add --lang fr)
saperlipopette report excel --output dmo-annexe.xlsx         # colour-coded accounts annex
```

## Documentation

- **[Commands](docs/commands.md)** — full CLI reference.
- **[Supported exports](docs/exports.md)** — accepted formats and how to produce them in SAP.
- **[Cracking workflow](docs/cracking.md)** — export → crack → potfile → wordlists.
- **[Rights and reports](docs/reports.md)** — SUIM, findings, HTML / Excel reports.
- **[RULES.md](RULES.md)** — how a USR02 table is read and classified (CODVN, roles, statuses, findings).

## Reports

- `report html` — one self-contained **offline** page: per-system status charts, password-hash
  breakdown, password policy (incl. per-user `SECURITY_POLICY`), findings with OWASP references, the
  full accounts table with critical transactions, a legend and a data-collection guide.
- `report excel` — a plain **accounts annex**: one sheet per `SID/MANDT` with colour-coded Type,
  Status, Lock and Validity columns.
- Both take `--lang en|fr` (fully translated, French included) and `--hide-pwd`;
  accounts cracked by the most recent potfile import are flagged **NEW** automatically. Detail in
  [`docs/reports.md`](docs/reports.md).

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

## License

**MIT** — see [`LICENSE`](LICENSE). Provenance of the SAP hash algorithms and their constants
(hashcat, John the Ripper, SAP documentation): see [`CREDITS.md`](CREDITS.md).
