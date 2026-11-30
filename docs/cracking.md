# Cracking workflow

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
- **Downward compatibility is the lever.** When `login/password_downwards_compatibility > 0`, the
  kernel still accepts the legacy `BCODE`/`PASSCODE` at logon even when a strong salted hash exists —
  crack the weak, fast hash and log in anyway. Legacy-only accounts are flagged in the findings.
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
`context.toml`), `defaults` (public SAP default passwords). After `escalate`, the suggested
hashcat/john commands to re-crack the PWDSALTEDHASH with the new wordlist (+ rules) are printed.

In **CODVN I**, cracking only the support PASSCODE leaves the account `partial` (not `cracked`): the
exact candidate is known but the reference is the PWDSALTEDHASH. `escalate` re-emits that candidate so
hashcat/john crack the PWDSALTEDHASH and the account reaches `cracked` on re-import (proven, never
presumed). CODVN F/G, where the PASSCODE *is* the reference, go straight to `cracked`. `--user-passwords` also writes a
`SID<TAB>client<TAB>BNAME<TAB>password` file. Status semantics (`cracked`/`partial`/`to_crack`…) are
in [`RULES.md` §3](../RULES.md#3-account-status).
