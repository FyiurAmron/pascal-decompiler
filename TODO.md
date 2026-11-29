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

- Finish standalone Rust EXE reconstruction: match the Python shared-data
  layout, pre-entry conversion, and main statement groups before enabling
  the whole-shell route by default.
- Finish standalone configuration parity for the TPU checksum toggle and
  comment-free bundle output.
- Feed native unit span counts into the standalone CLI ledger and verify
  BOMBKI's named source rows.
- Complete sibling TPU naming for BOMBKI: preserve dropped declaration
  groups and interface order, relay procedure bodies, and verify the
  named source rebuild without the verifier's object fallback.
- Port unmapped Python tests in batches of about 100 independent cases,
  sized to the code under test. Run the batch together and record passing,
  assertion-equivalent counterparts in [the Rust test census](docs/rust-test-census.tsv).
  Prioritize EXE source contracts and their shared data-layout dependencies.
- Port pointer, array, and record layout sweeps into the standalone bundle
  model so shared declarations reach unit and main statement rendering.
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
- Thin TPC emulation layer to replace the DOSBox-X/DOSEMU dependency.
- Custom thin project/machine-targeted decoder.
- Finish the [Python-to-Rust migration](docs/rust-porting-todo.md):
  extend the standalone CLI beyond detection, port bundle, linked-unit,
  and TPU rendering, and replace Python services called by native drivers.
- Rayon intra-process parallelism to replace fork workers:
  1. move the hot path to Rust, 2. implement Rayon over it,
  3. measure whether the small-fleet tax survives and tweak
  _MIN_POOL_JOBS accordingly.
