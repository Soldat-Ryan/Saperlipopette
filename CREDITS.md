# Credits

Saperlipopette re-implements SAP's password-hashing schemes (BCODE, PASSCODE,
iSSHA-1 / iSSHA-512) in pure Python for **offline verification**. The algorithms and
their fixed constants are not original to this project:

- **hashcat** (MIT License) — reference for the SAP hash modes: 7700/7701 (BCODE),
  7800/7801 (PASSCODE), 10300 and 35000 (PWDSALTEDHASH / iSSHA).
  <https://hashcat.net>
- **John the Ripper** (GPLv2+) — reference for the SAP `sapB` / `sapG` formats.
  <https://www.openwall.com/john/>

The "magic" constants these schemes use — the BCODE translation table and byte
array, and the PASSCODE *G* magic string — are constants of the SAP algorithms
themselves and are reproduced identically across public implementations.

- SAP table and field semantics (USR02, `CODVN`, `UFLAG`, `USTYP`, …) and the
  critical-transaction mapping draw on public SAP documentation and community
  references, including the **OWASP SAP Pentest Playbook**.

Every verification routine is covered by a known-answer test (see `tests/`), so a
wrong constant or step is caught rather than causing a silent false negative.
