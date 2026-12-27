# BUBBLE compiler control

`BUBBLE.PAS` and `ANMSPRT.PAS` are a manual reconstruction of the
application code in `corpus/BUBBLE.EXE`. They are an independent test
input. The CLI does not read them. Names, some types and unused storage
are inferred. The sources retain the observed score-table index-zero
access and uninitialized locals.

Use the TP 5.5 compiler, TURBO.TPL and GRAPH.TPU from
`tools/fetch_tp55.sh`. In a fresh directory containing those files and
the two sources, compile with `TPC /B /GD BUBBLE.PAS`. The opt-in
`native_bubble` tests compile two independent projects: this control
and the generated `BUBBLE.PAS` and `U0449.PAS`. The generated project
is compiled as emitted, without substitutions. Both builds must have
the same stock executable SHA-256.

`targets.txt` gives original and linked far-call destinations, unit
and inferred routine. `ds-words.txt` lists CS offsets of the 341
memory displacements and 23 pointer operands shifted by the compiler's
two reserved data bytes. The tests compare the entire main segment
through its final call after applying these address changes. They also
pin the SHA-256 of the full stock link, including the sprite unit.
The stock EXE differs from the corpus in the heap calling convention
and linked runtime code.

Leave `ORIGINALDS` undefined for stock TP 5.5. The separate recovered
System and Graph build uses `TPC /B /GD /DORIGINALDS BUBBLE.PAS`.
That switch reserves an additional word before the unit globals to
account for the older Graph data layout. Exact comparison also requires
restoring Graph's first two constant bytes and normalizing the MZ
relocation table. The stock compiler tests do not perform those steps.
