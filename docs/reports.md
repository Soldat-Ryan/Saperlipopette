# Rights and reports

```sh
saperlipopette import suim DEV-SM49-users.txt DEV-SE16-users.txt   # SID/client from the header
saperlipopette findings --sid DEV                 # findings at a glance (add --format json/csv)
saperlipopette report html  --sid DEV             # standalone offline page
saperlipopette report excel --sid DEV             # accounts annex (.xlsx)
```

## Rights (SUIM)

**SUIM** proves `S_TCODE` only (not the real authorization object); the header is checked against
the targeted system. A built-in critical-transaction referential (editable, example in
`data/critical_tcodes.toml`; override with `--critical-tcodes`) drives the priority score. Details
in [`RULES.md` §8](../RULES.md#8-rights-suim--scope-and-limits).

## Findings

`findings` lists every security and data-quality finding for the current snapshots and is the same
set shown in the reports. `--format json` / `--format csv` makes the results scriptable (CI, `jq`,
downstream tooling); `--lang en|fr` switches the text. Each finding references the relevant page of
the OWASP SAP Pentest Playbook.

## Reports

- **`report html`** — one self-contained **offline** page (inline CSS, SVG charts, nav menu,
  click-to-copy logins/commands; no CDN, minimal JS). It covers per-system status charts, the
  password-hash breakdown, the password policy (instance parameters and per-user
  `SECURITY_POLICY`), findings with their OWASP references, the full accounts table with critical
  transactions, a legend and a data-collection guide. Use `--split` for very large landscapes (one
  page per SID/client; past ~10k accounts the Excel annex is a better fit).
- **`report excel`** — a plain **accounts annex**: one sheet per `SID/MANDT` listing every account
  with colour-coded **Type**, **Status**, **Lock** and **Validity** columns, plus CODVN, reference
  hash, last logon and reason. Downloads as `.xlsx` (openable in Excel or Numbers).
  The **Status** column is deliberately **binary** (*cracked* / *not cracked* / *disabled*): an
  account is shown as compromised or not. The HTML report's finer **`partial`** status (a
  support/reference hash cracked, the logon hash not) folds into *not cracked* here, because the
  annex answers one question per account — compromised, yes or no — not how it was proven.
- Both reports accept **`--lang en|fr`** (fully translated, French included) and `--hide-pwd`.
  Accounts cracked by the **most recent potfile import** are flagged **NEW** automatically (same
  rule as `users`), no date to pass.
