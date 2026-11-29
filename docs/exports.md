# Supported exports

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

## Producing the exports

- **USR02** / **USH02** (logon records / their change history): SE16 or SE17 on the table, then
  download the list. USH02 is imported with `import ush02`; its hashes become `history`.
- **SUIM** (users authorized for a transaction): SUIM → by authorization values / by transaction for
  the critical tcodes, then export the user list. Imported with `import suim`.
- **Password policy** (`import params`): run report **RSPARAM** (or **RSPFPAR**) via SA38 — or read
  the values in RZ11 — and export the list.
- **Per-user security policies** (`USR02.SECURITY_POLICY`): already carried by a full USR02 export;
  the policy rules themselves live in transaction `SECPOL` (tables `SECPOL` / `SECPOLATTR`).
- **Format:** each of these supports **Unconverted** and **Text with tabs** — **prefer Unconverted**,
  it is the most robust.

Real exports are messy — corrupted `BNAME`s, look-alike accounts, out-of-domain field values. The
parser never crashes and surfaces each of these as a pentest signal; see
[`RULES.md` §10 *Data integrity*](../RULES.md#10-data-integrity).
