# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. Extend Pascal short-string recognition beyond pre-entry tables and improve confidence for
   isolated strings. Keep ambiguous bytes hexadecimal rather than guessing at code or other data.

2. Resolve far relocs

3. Resolve procedure/function boundaries

4. Add all other features required to fully decompile and recompile `tests/BOMBKI.EXE`
   byte-perfectly.

5. Add all other features required to fully decompile and recompile `tests/OTCHLAN.EXE`
   byte-perfectly.
