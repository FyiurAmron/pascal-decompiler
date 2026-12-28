# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### BUBBLE.EXE

- Lift the inline code left in the 5.x probes of `synthetic_tp5.json`,
  first the forms that drop far calls.
- Recover the procedures of P314, which fall back to a byte listing.
- Reduce the 5.5 System calls left inline in `RUNTIME.EXE`.
- Make `recompiles_native_pre_entry_wrappers_without_python` find
  `SYSTEMALIAS.TPU`.

### 1. DIGIWARR disasm

- Teach the unit conversion gates the {$G+} frame spellings
  (enter/leave, push-imm, imul-imm, sar/ror/rol-imm, bt*) alongside the 8086
  ones, so 0BB0/0176 keep their headers instead of declining to BASM (`enter
  2,0` still declines: its locals AboveBp break the frame model). Retire
  `hot_cross` procedure sharpening once the gates land (P9833's 7-pointer guess
  sharpens today with no call evidence; procedures already need hot_cross).
- Spell 286 BASM forms as instructions instead of db data when the emitted file
  carries {$G+} (enter/leave, push-imm, imul-imm, sar/ror/rol-imm, bt*),
  verified against the ledger (DIGIWARR carries {$G+}, the old games do not).
  Plain `enter` conflicts with the procedure-frame model and must decline; it is
  the only excluded form.
- Gate parked-entry function sharpening on a result-using call site (P9833's
  7-pointer guess sharpens today with no call evidence; procedures already need
  hot_cross).
- Keep the byte-perfect DIGIWARR instruction counts in
  `rebuilds_raw_digiwarr_byte_for_byte` moving toward zero. Check the
  four isolated Word resets in P03B8/P04B3 and the DX-first Port write
  in P2760 independently of the surrounding register saves. Require
  compiler evidence for each remaining machine-code boundary.

### 2. OTCHLAN source quality

- Lower the 72 gotos pinned by `otchlan_goto_ratchet`: shared exits out of
  nested blocks (23 to one label in TPD13ED.PAS), backward jumps from inside
  a block, and jumps to a shared tail. Most of those checked so far read as
  gotos of the author (see the log of 2026-12-28).
- Retype the arguments that still need a cast: fields of indexed records
  (`Word(G46D0[A0].F0000)`) and the elements of G3F82.
- Wrap source lines at about 100 columns.
- Merge the remaining filler locals into the variables that they belong to.
- Name main routines by code offset like unit routines, and give labels a
  prefix that locals do not use.

### 3. General

- Merge the word scan and the rows into one matcher per statement: collect
  the candidates of both at a position and prefer the one that covers more
  code, then the plainer text. Start with the joined conditions that only the
  scan finds (see the log of 2026-12-29).
- Make the 36 inexact programs of `corpus/synthetic/probes` link exactly
  (`"exact": false` in `tests/native_corpus/synthetic_link.json`). Resolve
  the two missing builds first (P043, P094).
- Remove the 5,604 assembly instructions left in the probe programs.
- Check `tools/tpc-aot` synthetic link bytes and compare whole-sweep times
  for `tools/tpc-static`, `tools/tpc-aot` and stock emu2.
- Probe checked file opens after a genuinely incomplete unit decode.
- Check split data placement when a symbolic consumer keeps the section
  after the gap live.
- Make every project in `corpus/synthetic` pure Pascal (listed in
  `tests/native_corpus/synthetic_link.json`). Remove the remaining 3,218
  assembly instructions (2,412 in mains and 806 in units) across 43
  projects. Remove `SYSLINK.OBJ` and `SYSTEM.TPU` dependencies in 36.
  Preserve all 143 exact links and compare the application sources with
  an isolated standalone build without installed stock libraries.
- Keep a main frame that is not a multiple of 256 bytes out of assembly.
- Decide whether to delete the grouping of pre-entry code. Only
  `TPDECOMP_MAIN_PROCS_AS_UNITS=0` and `asm_group_metrics` still use it.
- Check remaining DIGIWARR Pascal and BASM differences against
  the original instructions, preserving typed lifts and exact links.
- Find a compiler-checked way to keep raw pre-entry parameter headers when
  the procedure and main use different `$G` epilogues.
- Probe forged TPU record and table accesses against real declarations and
  relocation records before lifting them to Pascal.
- Drop guest-host implementation uses edges the guest's emitted source never
  references (DIGIWARR TPD1A2A names TPD0176 but calls nothing from it; no
  relocation backs it): the artifact edge defeats init-order prediction, so
  the evidence declines there. Gate on a byte-identical link; the main uses
  order stays data-pinned, only synthetic unit edges go (vision_uses_order).

## Future work (parked)

- Match $D+ absolute line tables in reconstruction (TRUE debug param names
  already read exactly, ck-correct; only table layout stays open; H6
  synthetic proves both halves; all TPL units are $D- so nothing real is
  blocked).
- Rule the $D+ follower values (debug-table offsets, readable live;
  $D- run law does not apply; all TPL units are $D-).
- Handle TP 5.5 inputs (separate toolchain, separate System layout).
- Lift cross-unit calls with arguments through callee TPU param decls
  (rows decline them to asm; zero cases in BOMBKI units).
- Place kept-but-clusterless TPU sections (main-only-referenced sit at cum per
  D4; zero BOMBKI cases).
- Custom thin project/machine-targeted decoder.
- Audit outstanding [standalone contracts](docs/rust-porting-todo.md)
  and add native regression tests for confirmed gaps.
- Measure linked-unit and pre-entry worker overhead and tune the native
  parallel thresholds.
