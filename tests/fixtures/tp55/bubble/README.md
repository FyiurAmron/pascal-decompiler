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
test replaces `EvaluateTrialBoard` and `ClearAndScoreMatches` with
automatically generated procedures. It binds external names and the
Boolean assignment to `AllSameType` to match this control. The CLI
output supplies their local declarations, expressions and control flow.

`targets.txt` gives original and linked far-call destinations, unit
and inferred routine. `ds-words.txt` lists CS offsets of the 341
memory displacements and 23 pointer operands shifted by the compiler's
two reserved data bytes. The test compares the entire main segment
through its final call after applying these address changes. It does
not validate the sprite unit or the stock libraries. The reconstructed
EXE differs in the heap calling convention and linked runtime code.
