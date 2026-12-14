# Commands

Full command reference. `saperlipopette <command> --help` is always the authoritative, up-to-date
source for options.

| Command | Purpose |
|---|---|
| `workspace create\|list\|use\|info\|delete [<name>] [--yes]` | Manage workspaces. `create <name>` also makes it active (like Metasploit's `workspace -a`; `--no-use` to skip); `use <name>` switches the active one (`./workspaces/.current`); `delete` removes the `.db` **and** its output folder — irreversible. |
| `import auto <file>... [--sid] [--mandant] [--format auto] [--force]` | Import many files at once, type auto-detected (USR02/USH02/SUIM/params); SID and client resolved per file, asked when missing. |
| `import usr02 <file> --sid SID [--mandant 100] [--label prod] [--format auto] [--dry-run] [--yes] [--force]` | Import a USR02 export, one snapshot per client. |
| `import ush02 <file> --sid SID [--mandant 100] [--label]` | Import USH02 (password change history); previous hashes become `history`. |
| `import suim <file>... [--sid] [--mandant] [--label]` | Import SUIM exports (users authorized for a transaction). |
| `import params <file> --sid SID [--label]` | Import password-policy parameters (RZ11/RSPARAM, experimental). |
| `potfile [<file>...] [--format auto\|hashcat\|john]` | Import hashcat/john potfiles; with no path, the standard hashcat/john potfiles found on the system. Cracks stored by hash value. Prints which accounts it newly cracked. |
| `hashes export [--tool hashcat\|john\|both] [--sid] [--mandant] [--role R]...` | Export uncracked hashes, one file per kind/variant/role, with suggested commands. |
| `wordlist cracked\|escalate\|context\|defaults [--sid] [--role R]... [--user-passwords] [--hide-pwd]` | Generate wordlists. |
| `users [--sid] [--mandant] [--active-only] [--dialog-only] [--pwned-only] [--status S]... [--suspicious-names] [--anomalies] [--unsafe-salt] [--user U]... [--hide-pwd] [--limit N]` | Accounts of the current snapshots, preceded by an exploitability summary (exploitable / critical / RFC-only / cracked), with anomalies, status, lock, validity and reason (look-alikes first). Accounts cracked by the most recent potfile import are tagged **NEW** in the Status column. |
| `findings [--sid] [--mandant] [--format table\|json\|csv] [--lang en\|fr] [--max-items N]` | Security and data-quality findings for the current snapshots; `--format json`/`csv` makes them scriptable (CI, `jq`, pipelines). |
| `stats [--sid] [--mandant]` | Counters per system/client: statuses, CODVN, user types, hashes per kind/variant/role, and accounts per **exact hash combination**. |
| `report excel\|html [--output] [--sid] [--mandant] [--hide-pwd] [--lang en\|fr] [--split]` | Generate the Excel accounts annex or the standalone offline HTML report. `--split` (HTML) writes one page per client. Accounts cracked by the most recent potfile import are flagged **NEW** automatically. |
| `diff --sid SID --mandant 100 [--label] [--from ID --to ID]` | Diff two snapshots (default: last two). |
| `anonymize FILE... [--out PATH]` | Structure-only copy of an export, safe to share when a file fails to parse: keeps headers, delimiters, widths, separators and anomalies; replaces every value (user names, hashes, SIDs, clients, names, dates) with same-length placeholders. Writes `<name>.anon<ext>`; never overwrites the source. |

Global option: `--workspace/-w <name or path.db>` (env `SAPERLIPOPETTE_WORKSPACE`). Without it, the
active workspace set by `workspace use` (`./workspaces/.current`) is used, else the only one present
in `./workspaces/`.

See [`RULES.md`](../RULES.md) for what the statuses, CODVN, roles and findings mean.

**Anonymizing a problematic file.** `anonymize` needs no workspace. It reproduces the exact
structure a parser sees (so a format/parsing bug still reproduces) while removing every real
value, so a file that fails to import can be shared for debugging without leaking data.
It masks values only — always review the output before sharing. When an import fails to parse a file, the error points to this command.

**Bulk import.** `import auto` takes many files (`import auto exports/*`) and auto-detects each
type. A batch may mix systems (prod, preprod, dev): the SID is read from a SUIM/params header when
present, and asked per file otherwise (USR02/USH02 do not carry it); exports with no MANDT (SE16N)
are asked for the client. A non-interactive run errors on a missing SID/client instead of prompting.
