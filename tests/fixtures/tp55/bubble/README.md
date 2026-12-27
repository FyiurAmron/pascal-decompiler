# BUBBLE compiler control

`BUBBLE.PAS` and `ANMSPRT.PAS` are a manual reconstruction of the
application code in `corpus/BUBBLE.EXE`. They are an independent test
input. The CLI does not read them. Names, some types and unused storage
are inferred. The sources retain the observed score-table index-zero
access and uninitialized locals.

Use the TP 5.5 compiler, TURBO.TPL and GRAPH.TPU from
`tools/fetch_tp55.sh`. In a fresh directory containing those files and
the two sources, compile with `TPC /B /GD BUBBLE.PAS`. The opt-in
`native_bubble` tests run the corresponding make build. The second
test replaces 15 main routines and the entire sprite unit with generated
Pascal. It binds external names, maps the Boolean representation of
`AllSameType` and `IntroSettled`, and inserts the reserved word before the first
sprite global. The CLI supplies the procedure bodies, local declarations
and sprite pointer table. The other main routines and global declarations
still come from this control.

`targets.txt` gives original and linked far-call destinations, unit
and inferred routine. `ds-words.txt` lists CS offsets of the 341
memory displacements and 23 pointer operands shifted by the compiler's
two reserved data bytes. The tests compare the entire main segment
through its final call after applying these address changes. They also
pin the SHA-256 of the full stock link, including the sprite unit.
The stock EXE differs from the corpus in the heap calling convention
and linked runtime code.
