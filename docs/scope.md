# Scope — what Saperlipopette answers

## What it is, and what it isn't

Saperlipopette is an **analysis and triage** tool for the credential side of a SAP pentest, not an
attack framework. It never touches a live system: it works entirely from a **USR02 export** you
already obtained — that export is its one prerequisite. It classifies the password hashes, drives the
offline cracking workflow, and ranks the results so you know **which cracked accounts are worth
using**: those that hold the transactions and authorizations that let you pivot further into the
landscape. Actually logging on and running those transactions stays in your hands.

Typical use: you have a USR02 dump (optionally USH02, SUIM, profile parameters) from an authorized
engagement and you want to get from "a few thousand rows" to "these N accounts are cracked, usable,
and sit on critical transactions" — with an evidence trail and a report to hand over.

## When the landscape uses SSO

SSO changes *how* users authenticate, not whether USR02 exists — the password hashes are often still
present (SSO added on top, a fallback left enabled). Whether a cracked hash is *actually* usable
**depends on the client's configuration**: if password logon is not disabled (`CODVN X`,
`login/disable_password_logon` / `DISABLE_PASSWORD_LOGON`) and SAP GUI / RFC still accept it, a
password logon can work despite portal SSO — but this is **not guaranteed** and depends on how the
instance is hardened.

Rather than answering in the abstract, the tool makes the question measurable: which accounts still
hold a live, crackable hash; which have password logon genuinely disabled; and which technical / RFC
accounts — commonly password-based — remain in scope. It does **not** read the SSO configuration
itself (external-identity mappings live in other tables).

## Hash handling, downward compatibility, and cracking

A USR02 row often carries **several** password hashes — a legacy `BCODE` (MD5, upper-cased, truncated
to 8 chars), a `PASSCODE` (SHA-1), a modern salted `PWDSALTEDHASH` (iSSHA-1/512) — plus history
(`USH02`, `OCOD*`). Saperlipopette classifies each by `CODVN` and by **role**: the hash the kernel
actually checks at logon, a weaker hash of the *same* password (an escalation shortcut), and stale /
history hashes worth cracking anyway. See [`../RULES.md`](../RULES.md) for the full classification.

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
