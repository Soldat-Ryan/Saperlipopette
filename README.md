Saperlipopette

Offline toolkit to exploit a SAP **USR02** table retrieved during an **authorized** SAP pentest:
snapshot tracking, hash roles per `CODVN`, cracking workflow, rights cross-check and reporting.

<p align="center">
  <img src="https://github.com/user-attachments/assets/b6ea9dd1-bed4-4e7d-a192-af45f41c4902" alt="Saperlipopette demo — import, crack, escalate, report" width="800">
</p>

Repository: <https://github.com/Soldat-Ryan/Saperlipopette>

Saperlipopette is an **analysis and triage** tool for the credential side of a SAP pentest — not an
attack framework. It works entirely offline from a **USR02 export** you already obtained: it
classifies the password hashes, drives the offline cracking workflow, and ranks the results so you
know which cracked accounts are actually usable to pivot further. Actually logging on stays in your
hands.

> **Scope, SSO landscapes and the hash model** — see [`docs/scope.md`](docs/scope.md) and
> [`RULES.md`](RULES.md). The full manual lives in [`docs/`](docs/).

## Legal and ethical use

**Saperlipopette is for authorized security testing only** — a signed penetration-test engagement, a
bug bounty within its scope, a lab you own, or a CTF. Using it against systems or data you are not
authorized to test is illegal in most jurisdictions and is not a supported use case.

The tool processes real credential material (password hashes, and cracked passwords in clear). You
are responsible for handling that data lawfully: keep workspaces, wordlists, potfiles and reports on
controlled storage and destroy them at the end of the engagement. The software is provided **as is,
without warranty**. See [`SECURITY.md`](SECURITY.md).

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

### Shell completion

```sh
saperlipopette --install-completion    # bash, zsh or fish — then restart your shell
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
saperlipopette diff  --sid PRD --mandant 100          # last two snapshots
```

### Try it on the bundled demo data

Fully synthetic sample data ships in [`demo/`](demo/) — clone the repo and run the whole flow end to end:

```sh
saperlipopette workspace create dmo-demo                      # create + activate a workspace
saperlipopette import usr02 demo/DMO-100-SE16-USR02.txt --sid DMO --yes
saperlipopette import auto  demo/DMO-300-SE16N-USR02.txt --sid DMO   # type + format auto-detected

saperlipopette users                                         # status, lock, validity and the reason per account
saperlipopette stats                                         # which hashes each account holds

saperlipopette hashes export --tool both                     # hash files + ready hashcat / john commands
saperlipopette potfile                                       # reports exactly which accounts it just cracked
saperlipopette users --status cracked -s partial --hide-pwd  # cracked (proven) + partial leads, masked

saperlipopette wordlist escalate                             # reuse cracked BCODE/PASSCODE to attack PWDSALTEDHASH
saperlipopette potfile                                       # re-import — a partial flips to fully cracked

saperlipopette import params demo/DMO-RSPARAM.txt --sid DMO  # password policy (RSPARAM)
saperlipopette import suim   --sid DMO demo/DMO-SUIM-*.txt   # critical rights (SUIM)
saperlipopette findings                                      # every finding in one place (--format json|csv)
saperlipopette report html  --output dmo-report.html         # self-contained offline report (add --lang fr)
saperlipopette report excel --output dmo-annexe.xlsx         # colour-coded accounts annex
```

## Documentation

- **[Scope](docs/scope.md)** — what the tool answers, SSO landscapes, and the hash model.
- **[Commands](docs/commands.md)** — full CLI reference.
- **[Supported exports](docs/exports.md)** — accepted formats and how to produce them in SAP.
- **[Cracking workflow](docs/cracking.md)** — export → crack → potfile → wordlists.
- **[Rights and reports](docs/reports.md)** — SUIM, findings, HTML / Excel reports.
- **[RULES.md](RULES.md)** — how a USR02 table is read and classified (CODVN, roles, statuses, findings).

## Workspaces and snapshots

- One workspace = one client = one SQLite file (`./workspaces/<name>.db`); generated files go to
  `./workspaces/<name>/<SID>-<MANDT>/`. **End of engagement: delete both.**
- Each import fingerprints the file and the normalized rows (SE16 / SE16N / SE17 of the same data
  share a fingerprint): identical snapshots are skipped unless `--force`, otherwise the diff with the
  previous snapshot is shown **before writing** (`--yes` non-interactive, `--dry-run` for the diff only).
- Cracked passwords are stored **in clear** (pentest tool, assumed) and bound to the hash value;
  `--hide-pwd` masks them on display and in exports.

## Development

```sh
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest
python tests/fixtures/synth.py     # regenerate the synthetic fixtures
```

- Tests use **synthetic fixtures** only (`tests/fixtures/`): real layouts, fake names and hashes.
- Real client data (`SAMPLES/`, `workspaces/`, potfiles, reports) is git-ignored and must never be
  committed. A file that fails to parse can be shared safely via `saperlipopette anonymize`.
- Core modules (`parsers`, `records`, `hashes`, `importer`, `queries`) use the standard library only;
  `typer` / `rich` are confined to `cli.py` / `render.py`, `openpyxl` to `reports/excel.py`.

## Feedback

Saperlipopette has been validated on synthetic fixtures and a handful of real exports, but SAP
export formats vary a lot between systems and releases. If you run it on yours, I'd love to hear
what works and what breaks — open an issue or get in touch.

If a file fails to parse, you don't need to share sensitive data: run
`saperlipopette anonymize <file>` to produce a structure-only copy (headers, delimiters and layout
preserved, every value masked) and send me that — it's enough to reproduce and fix the bug.

## License

**MIT** — see [`LICENSE`](LICENSE). Provenance of the SAP hash algorithms and their constants
(hashcat, John the Ripper, SAP documentation): see [`CREDITS.md`](CREDITS.md).
