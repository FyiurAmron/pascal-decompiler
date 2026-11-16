# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### Exigent
- Emit line-numer based code if TPUs are available (similar to current
  TPU emission which respects it)

### 1. OTCHLAN disasm

- Grind until byte-perfect 100% Pascal, or <100% with strongly-proven
  non-Pascal injected asm.

### 2. DIGIWARR disasm

- Convert every raw `call TPDR1A34 + off` site (test_kept_system_refs_ratchet
  pins the never-grow baseline, 339 total; helper census in docs/analysis-log.md
  2026-11-03). Next: the string-helper rows. Dormant divergence notes kept:
  1A34's text_write_str/long diverge from stock past their 16-byte prefixes, and
  its str_*/random_limit copies are stock-identical for 48 bytes (no fingerprint
  can tell them from System's - needs a segment gate if a row ever fires on
  them; none fires today).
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

- Drop guest-host implementation uses edges the guest's emitted source never
  references (DIGIWARR TPD1A2A names TPD0176 but calls nothing from it; no
  relocation backs it): the artifact edge defeats init-order prediction, so
  the evidence declines there. Gate on a byte-identical link; the main uses
  order stays data-pinned, only synthetic unit edges go (vision_uses_order).

### 4. TPU decompilation

Contract: faithful-mixed reconstruction under the universal
provenance partition (external procs, bit 0x08, plus impl-only
entries in shared blocks link from synthesized $L; Pascal and
assembler bodies decompile to source). OBJ only where the
original linked OBJ; Pascal-originated bodies never ride it.
- Handle reconstructing the pending TURBO.TPL component TPUs:
  - [ ] SYSTEM : note it's a stretch goal. It uses hacks. Not handling it is OK.

## Future work (parked)

- Match $D+ absolute line tables in reconstruction (TRUE debug param names
  already read exactly, ck-correct; only table layout stays open; H6
  synthetic proves both halves; all TPL units are $D- so nothing real is
  blocked).
- Close the checksum closed form: w_i(N) run values (N13+),
  pair-sign pattern, tiny-residue law, const-name hash,
  mixed-kind sequential STEP (rules + N2-12 data shipped;
  probes ck_trivial/ck_visibility/ck_stale_n/ck_stale_laws).
- Handle TP 5.5 inputs (separate toolchain, separate System layout).
- Lift cross-unit calls with arguments through callee TPU param decls
  (rows decline them to asm; zero cases in BOMBKI units).
- Place kept-but-clusterless TPU sections (main-only-referenced sit at cum per
  D4; zero BOMBKI cases).
