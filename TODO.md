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

2. Resolve far relocs. DONE for bundle projects (this
   session): --project-dir binds every relocated far
   call to its target segment's unit symbol
   (`call TPDRxxxx + XXh`), so TPC's linker emits the
   relocation the original image carries, and the
   extracted segments' internal references become OMF
   fixups. The standalone listing still emits relocated
   far calls as db data (no linker is involved there).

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
   procedure-level constants can interleave with the globals;
   the multi-file project bundle (2026-10-03) preserves the
   57120 image bytes beyond the main code segment
   byte-for-byte as OMF-backed units, and every far call the
   disassembly resolves becomes a real relocation (3222
   rebuilt = 3222 resolved); the Integer inference
   (2026-10-03) types 72 of the 95 word globals signed
   (signed-jump compares, cwd promotion), which the P2
   codegen shapes require (jge, single-byte cwd).
   Not reachable: whole-image byte-perfection (the
   original keeps the System unit code in a separate segment
   1C71h, which TPC inlines into the main code segment).
   Remaining for in-segment byte-perfection: convert the P2
   statements (the ten x := s moves into the global at
   ds:0564h and the constant-carrying writeln calls) to
   native Pascal with procedure-level constants, then
   re-measure the data base and the fillers (the base and
   fillers are unaffected by the Integer inference: Integer
   is 2 bytes and word-aligned exactly like Word). Other remaining
   differences: the relocation sites sit off the original's
   (pre-entry 0..+13 bytes from the wrapper frames, body -18
   from the dropped 33-byte startup glue versus the 15-byte
   wrapper glue; assembler-procedure chunks with RET-aligned
   boundaries remove both), the unit link order (TPC places
   units in reverse-dependency order; the original's order
   follows its lost uses clause, recoverable from the
   startup's unit-init call sequence), the 60 far calls whose
   opcodes the linear disassembly cannot resolve (misclassified
   string records, misaligned code gaps), the dropped extended
   unit-startup far calls (their targets live in the separate
   segments), and the compiler's own System/DATA/STACK
   segments the rebuilt image carries past the original's
   1D4F image end.

5. Improve the OTCHLAN round trip as far as stock TPC 7.0 allows.
   Same achieved state and blockers; per-part displacement +3/-2/-7
   (negative where TPC's benign re-encodings save more than the glue
   adds). Additionally the original was compiled with a different TPC
   7.0 build (StackCheck at 0530, not 02CD), and 65280 image bytes
   beyond the code segment are not reconstructed.

## Future goals

1. Multi-pass refinement loop (pngcrush-style): keep the
   reconstructed IR across passes, emit code, round-trip it
   through stock TPC, score accuracy against the input EXE
   (image-byte match plus relocation-site match, per region
   so partial progress stays visible), and feed the scored
   result into the next pass, which applies progressively
   looser heuristics - including nondeterministic ones such
   as Monte-Carlo candidate generation. Keep a pass only if
   the score improves; stop after m passes with no gain.
   Prerequisites: a richer IR first (procedures, statements,
   and consts as data - today it is a _Line list carrying
   text plus metric facts); deterministic output (seeded
   search, logged seeds, the best artifact emitted
   byte-identically - test_output_is_deterministic stays
   green); and a compile budget per scored pass (each costs
   a DOSBox build, so the loop is an overnight tool, not
   part of the test suite). Note the gradient plateaus
   early: TPC-linker-controlled layout (segment order,
   System routine subset) does not move until the whole
   program converges, so per-procedure scoring carries the
   signal until then.

2. Full TP 5.5 support: the synthetic var section, the OMF
   bundle with linkable far calls, and statement conversion
   are TP 7.0 asm-dialect only; 5.5 reconstructs code as
   inline byte lists with the disassembly in comments.
   Each 7.0-only capability needs a 5.5 counterpart (or a
   documented reason one cannot exist) plus TPC 5.5 probes
   for every codegen shape the converter relies on.

3. Other TP versions: 6.0 (TPU9), TPP/TPW, and any further
   formats (README lists them as not done). Each needs
   version detection, a dialect profile, and its own probe
   set before reconstruction support.
