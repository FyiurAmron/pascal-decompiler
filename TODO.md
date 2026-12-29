# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### Turbo Pascal 5.x

- Lift the inline code left in the 5.x probes of `synthetic_tp5.json`,
  first the forms that drop far calls.
- Recover the procedures of P314, which fall back to a byte listing.
- Reduce the 5.5 System calls left inline in `RUNTIME.EXE`.

### 1. DIGIWARR disasm

- Lift the `imul` rows left as `db` data in TPD0176 and the register copies
  in the non-canonical direction beside them.
- Keep the byte-perfect DIGIWARR instruction counts in
  `rebuilds_raw_digiwarr_byte_for_byte` moving toward zero. Check the
  four isolated Word resets in P03B8/P04B3 and the DX-first Port write
  in P2760 independently of the surrounding register saves. Require
  compiler evidence for each remaining machine-code boundary.

### 2. General

- Make `recompiles_native_pre_entry_wrappers` find
  `SYSTEMALIAS.TPU`.
- Fix the opt-in `otchlan_per_owner_13ed_links`: no `G5870: Integer` in the
  host source.
- Let `direct_tpu_rebuild_matches_modulo_build_stamp` accept a build stamp
  that shares a byte with the original.
- Remove the 4,781 assembly instructions left in the probe programs.
- Check `tools/tpc-aot` synthetic link bytes and compare whole-sweep times
  for `tools/tpc-static`, `tools/tpc-aot` and stock emu2.
- Probe checked file opens after a genuinely incomplete unit decode.
- Check split data placement when a symbolic consumer keeps the section
  after the gap live.
- Make every project in `corpus/synthetic` pure Pascal (listed in
  `tests/native_corpus/synthetic_link.json`). Remove the remaining 3,044
  assembly instructions across 43 projects. Remove `SYSLINK.OBJ` and `SYSTEM.TPU` dependencies in 36.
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

## Future work (parked)

- Match $D+ absolute line tables in reconstruction (TRUE debug param names
  already read exactly, ck-correct; only table layout stays open; H6
  synthetic proves both halves; all TPL units are $D- so nothing real is
  blocked).
- Rule the $D+ follower values (debug-table offsets, readable live;
  $D- run law does not apply; all TPL units are $D-).
- Lift cross-unit calls with arguments through callee TPU param decls
  (rows decline them to asm; zero cases in BOMBKI units).
- Place kept-but-clusterless TPU sections (main-only-referenced sit at cum per
  D4; zero BOMBKI cases).
- Custom thin project/machine-targeted decoder.
- Audit outstanding [standalone contracts](docs/rust-porting-todo.md)
  and add native regression tests for confirmed gaps.
- Measure linked-unit and pre-entry worker overhead and tune the native
  parallel thresholds.
