# BUBBLE compiler control

`BUBBLE.PAS` and `ANMSPRT.PAS` are a manual reconstruction of the
application code in `corpus/BUBBLE.EXE`. They are an independent test
input. The CLI does not read them. Names, some types and unused storage
are inferred. The sources retain the observed score-table index-zero
access and uninitialized locals.

The input is a TP 5.0 link. Use TPC.EXE, TURBO.TPL and GRAPH.TPU from
`tools/tp50`, or from `tools/fetch_tp55.sh` for TP 5.5. In a fresh
directory containing those files and the two sources, compile with
`TPC /B /GD BUBBLE.PAS`.

The opt-in `native_bubble` tests make three links:

- This control with TPC 5.0 equals the input. The test first widens
  `Reserved0704` in `ANMSPRT.PAS` to four bytes, the size of the gap in
  the input.
- The generated `BUBBLE.PAS` and `TPD0449.PAS` with TPC 5.0 equal the
  input. They are compiled as emitted, without substitutions.
- This control as written, with TPC 5.5, matches the main segment after
  the address changes below. The linked libraries differ.

`targets.txt` gives original and linked far-call destinations, unit
and inferred routine. `ds-words.txt` lists CS offsets of the 341
memory displacements and 23 pointer operands shifted by the two data
bytes that TPC 5.5 reserves. The 5.5 test compares the entire main
segment through its final call after applying these address changes. It
also pins the SHA-256 of the full link, including the sprite unit.
