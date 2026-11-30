# Messages and caveats

Non-obvious messages the CLI prints, and what to do about them.

## `BCODE/PASSCODE not exported (… in BNAME) — crack manually`

For **BCODE** and **PASSCODE**, the **BNAME is the salt**. When a BNAME cannot be expressed in a
hashcat/john hash line — a leading/trailing space, a `$` or `:`, or non-ASCII / control characters —
the SAP code-page salt would not match the file's UTF-8 bytes, so the hash is **not exported** and
the account is flagged instead. These have to be cracked **by hand** (reproduce the exact salt
yourself). `PWDSALTEDHASH` embeds its own salt and is never affected. List the accounts with
`users --unsafe-salt`.

## `LOOK-ALIKE ACCOUNTS: …` / `LOOK-ALIKE of …`

Two accounts whose names *read* the same but are **distinct** for SAP — e.g. `" ADMIN"` with a
leading space vs `"ADMIN"`, or a name using a Cyrillic look-alike letter — each with its own
password. A classic hidden-account trick, shown first in `users`. Leading/trailing spaces are quoted
(`" ADMIN"`) so the difference is visible.

## `field anomalies (…)` / the `data_anomalies` finding

Malformed or inconsistent USR02 values: unknown `CODVN` / `USTYP`, odd `UFLAG` (including the
inconsistent `+1` bit), malformed `PWDSALTEDHASH`, leading spaces, inverted validity dates… Often a
direct database write or a broken export. Inspect with `users --anomalies` or `findings`.
