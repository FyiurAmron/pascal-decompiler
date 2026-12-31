# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### Turbo Pascal 5.x

- Lift the inline code left in the 5.x probes of `synthetic_tp5.json`,
  first the forms that drop far calls.
- Recover the procedures of P314, which fall back to a byte listing.
- Reduce the 5.5 System calls left inline in `RUNTIME.EXE`.

### Borland Pascal protected mode

- Raise JAZZ Pascal body coverage to 133629 bytes (75%). Trace the
  remaining nine `Move` and two `FillChar` assembly calls, starting with
  far buffers loaded from the stack frame.
- Recover the remaining indexed record accesses in JAZZ 0008:2958 and
  0009:1555, including pointer reloads after conditional branches.
- Trace the nine remaining assembly calls to 0006:3B08, the 24 to 0009:0002
  and the 32 `Random` calls at System:1941 in the JAZZ segment listings.
- Compare BPC frame and branch choices in partial `BPCMAP.TSV` blocks,
  starting with 0008:2958 and 0005:6B6A. Reduce the inline data in
  `LinkFragments`.
- Follow tail jumps and shared entries in JAZZ segments 0007 and 0009,
  starting with 0009:3B01, 3EB6 and 3EBD.
- Trace callback addresses stored with CS and registered with DPMI in
  segment 0009, keeping code separate from the MASI data.
- Distinguish references to initialized data from uninitialized globals
  in the NE automatic data segment.

### General

- Classify or lift the remaining assembly in the 178 open 7.x probes.
- Check `tools/tpc-aot` synthetic link bytes and compare whole-sweep times
  for `tools/tpc-static`, `tools/tpc-aot` and stock emu2.
- Probe checked file opens after a genuinely incomplete unit decode.
- Check split data placement when a symbolic consumer keeps the section
  after the gap live.
- Classify or lift the remaining 3,044 assembly instructions across 43
  small and large synthetic projects in `tests/native_corpus/synthetic_link.json`.
  Remove `SYSLINK.OBJ` and `SYSTEM.TPU` dependencies in 36.
  Preserve all 143 exact links and compare the application sources with
  an isolated standalone build without installed stock libraries.
- Keep a main frame that is not a multiple of 256 bytes out of assembly.
- Decide whether to delete the grouping of pre-entry code. Only
  `TPDECOMP_MAIN_PROCS_AS_UNITS=0` and `asm_group_metrics` still use it.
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
