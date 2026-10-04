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
   Achieved: the intended byte stream is exact; the pre-entry
   is emitted as RET-aligned chunk procedures with no frame
   glue, so all 1843 resolved pre-entry relocation sites land
   at the original offsets (the 3 trimmed RET bytes are the
   only missing bytes); near jumps TPC would shorten stay
   exact bytes as db data; the synthetic global var section
   (2026-10-03) places every global at its original
   data-segment offset, so procedure-level constants can
   interleave with the globals; the multi-file project
   bundle (2026-10-03) preserves the 57120 image bytes beyond
   the main code segment byte-for-byte as OMF-backed units,
   with every resolved far call a real relocation (3222
   rebuilt = 3222 resolved); and the Integer inference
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
   is 2 bytes and word-aligned exactly like Word); the
   SystemSymbols dictionary names interface offsets for
   recognizing those statement shapes (runtime helpers stay
   numeric). 27 P1 sites (`mov dx,ax`/`add ax,dx` as
   8BD0/03C2) reproduce with no probed construct on our
   toolchain, so they can only byte-match as db data until a
   db_note rule covers re-encoded forms. Other remaining
   differences: the body relocation sites sit a uniform -5
   bytes off the original's (the dropped 33-byte startup glue
   versus the chunk calls and TPC startup; the pre-entry sites
   sit at the original offsets under the RET-aligned chunks),
   the unit link order (TPC places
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
   adds). OTCHLAN links an unknown TP build (StackCheck at 0530,
   not 02CD; 34 helper offsets foreign to every bundled TPL;
   detect_build reads None), so no toolchain in this repo
   matches it - matching needs a TURBO.TPL whose System puts
   StackCheck at 0530. Additionally the 65280 image bytes
   beyond the code segment are not reconstructed.

6. Recover each procedure's frame from bp-relative operands.
   DONE (recovery, this session): frame_of() reads locals and
   parameters as (bp offset, access width) pairs in declaration
   order, plus the frame size (the StackCheck immediate) and the
   callee-popped `ret N` bytes; globals are the operands with no bp
   reference. Verified against TPC 7.0 on a twelve-procedure matrix
   of declared signatures (FRAME_SRC in tests/probes.py) and on both
   sample EXEs, so signatures and call-site argument mapping (item 9)
   have their input: all 19 BOMBKI spans recover empty frames, so its
   call sites pass nothing, while OTCHLAN recovers 36 of 39 frames but
   cannot be recompiled (item 5). Byte comparison of an emitted
   signature's frame and StackCheck bytes against the original follows
   with item 7, where signatures get emitted.

7. Emit one Pascal procedure block per located span at its
   original position (synthetic names until symbol recovery
   exists), each with its const run attached, and the main
   block calling the procedures.
   DONE (procedure blocks, this session): each span plus the
   const run that precedes it becomes one `assembler;`
   procedure (TPD_CODE_PREFIX_NN) in byte order, with the
   const run as db data at the block head - a Pascal `const`
   would need a string-value use to be emitted at all, which
   costs code bytes (probe). A block gets no frame and no
   StackCheck, and its final plain RET is dropped so TPC's
   appended RET replaces it instead of shifting what follows;
   spans ending in `ret N` cannot be cut and join the next
   cuttable span. A main-block call to a block's entry is
   emitted as a real Pascal call (byte-neutral against the db
   form it replaces, _piece_entries), so `begin` only calls
   the blocks nothing else reaches: 6 for BOMBKI, 16 for
   OTCHLAN, every block referenced (TPC drops an unreferenced
   assembler procedure). Verified: the rebuilt bundle
   reproduces the pre-entry up to the known P1 re-encodings
   (first diff 3751) with every bundled segment back at its
   baseline paragraph, both relists compile under TPC 7.0
   (20/19 procedures), suite at 142 passed, 1 skipped.
   Remaining: progressive body conversion (that is item 8),
   then re-measure S and the fillers after each conversion
   (layout interactions).

8. Convert statement patterns to native Pascal with
   probe-verified codegen, one pattern family at a time,
   starting with item 4's P2 statements: comparisons,
   word/longint/string assignments, writeln arities,
   Read/ReadLn, string operations, Random, loops, case,
   boolean logic. Each pattern needs a TPC probe proving
   byte-match plus anchored tests, and the Error124
   metric needs Pascal-statement costs (it is calibrated
   on asm/db lines only) or the splitter mis-cuts
   converted procedures. Internal runtime helpers (09D7
   and kin) need entry-shape identification first: their
   offsets carry no symbol entries.

9. Resolve calls: System and runtime far calls to native
   identifiers via SystemSymbols where named, via the
   helper-shape catalog where anonymous; near
   inter-procedure calls to Pascal calls once item 6
   yields signatures (done: BOMBKI passes no arguments at
   any of its 21 near calls, OTCHLAN's argument lists are
   recovered but its round trip stays blocked); far calls
   into other units stay linkable TPDR symbols until those
   units are recursively decompiled (future).

   Order: 8 next (7's procedure blocks are done, so each
   family is byte-verified per procedure region), then 9b
   once signatures are emitted (BOMBKI needs none - all 21
   near calls pass nothing), 9c last. BOMBKI first; OTCHLAN stays
   blocked on its toolchain and var model.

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
