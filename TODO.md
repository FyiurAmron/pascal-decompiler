# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. Extend Pascal short-string recognition beyond pre-entry tables (pre-entry records
   already carry the three-kind confidence split: code-referenced, plain, possible).
   Keep ambiguous bytes hexadecimal rather than guessing at code or other data.
   The detector also has false positives in code regions (analysis-log.md, 2026-10-02):
   it misreads cmp immediates and following code bytes as length-prefixed string
   records, so the pre-entry has less real string data and more code than the
   segment map shows; boundary detection must align with instruction boundaries.

2. Resolve far relocs

3. Resolve procedure/function boundaries. DONE for BOMBKI
   (this session): the epilogue scan - backward from each
   near-call entry target for the final pop bp; ret /
   ret imm16 whose end begins a clean length-prefixed
   string run - splits the 45263-byte pre-entry exactly
   into 18 procedures + the main block, with the
   interleaved constants before each (code+const sums to
   45263 with no residue). The detection is a heuristic
   (the epilogue form and the clean string run); whether
   it generalizes to other executables is unverified. The
   spans are a foundation only: the interleaved layout
   they enable is blocked by item 4's assignment-code
   blocker, so they are not yet consumed by the emitter.

4. Improve the BOMBKI round trip as far as stock TPC 7.0 allows.
   Achieved: the intended byte stream is exact, and the $S-
   glue reduction cuts the per-part displacement to +3/+5/+10
   bytes. Not reachable: whole-image byte-perfection (the
   original keeps the System unit code in a separate segment
   1C71h, which TPC inlines into the main code segment);
   in-segment byte-perfection (the interleaved layout needs
   x := s with x a global variable at a data-segment address
   that TPC derives from the variable declarations - the same
   beyond-segment blocker: without the declaration layout TPC
   cannot place x at the right address, so the generated move
   code cannot byte-match, see analysis-log.md). Remaining
   differences: the wrapper-glue shift, the dropped extended
   unit-startup far calls (their targets live in the separate
   segments), and the 57120 image bytes beyond the main code
   segment (data segments, System unit code).

5. Add all other features required to fully decompile and recompile `tests/OTCHLAN.EXE`
   byte-perfectly. Same wrapper-glue (per-part displacement +3/-2/-7) and unit-init
   gaps; additionally the original was compiled with a different TPC 7.0 build
   (StackCheck at 0530, not 02CD), 65280 image bytes beyond the code segment are not
   reconstructed, and the System unit code sits in a separate segment (1B4Ch).
