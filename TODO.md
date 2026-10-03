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
   spans are consumed by the synthetic var-section
   derivation (2026-10-03): only instructions inside
   procedure spans and the main block carry real data
   references.

4. Improve the BOMBKI round trip as far as stock TPC 7.0 allows.
   Achieved: the intended byte stream is exact, and the $S-
   glue reduction cuts the per-part displacement to +3/+5/+10
   bytes; the synthetic global var section (2026-10-03) places
   every global at its original data-segment offset, so
   procedure-level constants can interleave with the globals.
   Not reachable: whole-image byte-perfection (the
   original keeps the System unit code in a separate segment
   1C71h, which TPC inlines into the main code segment).
   Remaining for in-segment byte-perfection: convert the P2
   statements (the ten x := s moves into the global at
   ds:0564h and the constant-carrying writeln calls) to
   native Pascal with procedure-level constants, then
   re-measure the data base and the fillers. Other remaining
   differences: the wrapper-glue shift, the dropped extended
   unit-startup far calls (their targets live in the separate
   segments), and the 57120 image bytes beyond the main code
   segment (data segments, System unit code).

5. Improve the OTCHLAN round trip as far as stock TPC 7.0 allows.
   Same achieved state and blockers; per-part displacement +3/-2/-7
   (negative where TPC's benign re-encodings save more than the glue
   adds). Additionally the original was compiled with a different TPC
   7.0 build (StackCheck at 0530, not 02CD), and 65280 image bytes
   beyond the code segment are not reconstructed.
