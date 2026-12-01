# Security policy

## Intended use

Saperlipopette is a **dual-use** security tool for **authorized** SAP penetration testing only
(see *Legal and ethical use* in the [README](README.md)). It analyzes a SAP `USR02` table and the
credential material it contains. Do not use it against systems or data you are not explicitly
permitted to assess.

## Handling sensitive data

The tool reads and stores real credential material — password hashes, and cracked passwords in
clear text — so treat every artifact it produces as secret:

- Workspaces (`./workspaces/<name>.db`) and generated files
  (`./workspaces/<name>/<SID>-<MANDT>/`: hash exports, wordlists, reports) contain client data.
  Keep them on controlled, encrypted storage.
- Never commit real data. `SAMPLES/`, `workspaces/`, potfiles and reports are git-ignored; verify
  nothing real reached the git history before sharing a clone.
- `--hide-pwd` masks passwords in displays and exports when you need to share output.
- **Delete workspaces and their generated folders at the end of each engagement.**

The repository itself ships only **synthetic fixtures** (fake names, fake hashes): no real hash or
password is part of the project.

## Reporting a vulnerability

If you find a security issue **in Saperlipopette itself** (e.g. a parser crash on crafted input, a
path traversal, an unsafe file write), please report it privately — do **not** open a public issue
with a working exploit.

- Preferred: use GitHub's **private vulnerability reporting** (repository → Security → Report a
  vulnerability — <https://github.com/Soldat-Ryan/Saperlipopette/security/advisories/new>); or
- email **tadlos.nayr@proton.me**.

Please include the version or commit, the platform, and minimal steps to reproduce. Reports are
acknowledged within a few days. Coordinated disclosure is appreciated: please allow reasonable time
for a fix before publishing details.

**Out of scope:** findings produced *about a target SAP system* (that is the tool working as
intended), and issues in third-party dependencies (report those upstream).
