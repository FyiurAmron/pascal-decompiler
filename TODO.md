# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### 1. OTCHLAN disasm

- Grind until byte-perfect 100% Pascal, or <100% with strongly-proven
  non-Pascal injected asm.

### 2. DIGIWARR disasm

- Convert every raw `call TPDR1A34 + off` site (test_kept_system_refs_ratchet
  pins the never-grow baseline, 339 total; helper census in docs/analysis-log.md
  2026-11-03). Prioritize calls into blocks omitted by the stock link.
  Gate removal of the recovered `SYSTEM.TPU` on a byte-perfect stock link.
- Cover TPD0176's dead-param hole [+8,+12) (G+ procs 357A/6EF7, ret 12): parse
  the call shapes (far, far, push-imm8, push-bp static link) for caller cover;
  synthesized unanimous shapes prove recovery/conversion to census 96/96 (recon
  2026-11-02, see analysis log).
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
- Grind until byte-perfect 100% Pascal, or <100% with strongly-proven
  non-Pascal injected asm.

### 3. General

- Compare `tools/tpc-static` and `tools/tpc-aot` with stock emu2 on the
  synthetic project link sweep, checking bytes and whole-sweep time before
  backend selection.
- Probe checked file opens after a genuinely incomplete unit decode.
- Check split data placement when a symbolic consumer keeps the section
  after the gap live.
- Make every project in `corpus/synthetic` pure Pascal (listed in
  `tests/native_corpus/synthetic_link.json`). 67 of 143 are; the rest keep
  7,368 assembly instructions (6,176 in main programs, 1,192 in units BU of
  A7 and CU of A8), and 65 link `SYSLINK.OBJ` and a rebuilt `SYSTEM.TPU`.
  BU compiles from source but needs object types to lose its BASM method
  bodies. All 143 already rebuild exactly; keep it.
- Keep a main frame that is not a multiple of 256 bytes out of assembly.
- Recover Real parameters of the main program's procedures.
- Decide whether to delete the grouping of pre-entry code. Only
  `TPDECOMP_MAIN_PROCS_AS_UNITS=0` and `asm_group_metrics` still use it.
- Reconcile the remaining OTCHLAN and DIGIWARR Pascal and BASM differences
  with Python, preserving typed lifts, branch targets and exact links.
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
- Integrate verified local static TPC runners into compiler selection.
- Custom thin project/machine-targeted decoder.
- Finish the [Python-to-Rust migration](docs/rust-porting-todo.md): audit
  outstanding standalone contracts, reconcile CLI artifacts and replace
  Python services called by the extension drivers.
- Measure linked-unit and pre-entry worker overhead and tune the native
  parallel thresholds.
