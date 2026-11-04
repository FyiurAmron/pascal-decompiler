Vision: far affirmative string ifs (BOMBKI main 8C class).

Seven cookie-cutter sites read `if G0564 <> 'EXIT'
then begin <E9 +8C> end` with a ~140-byte fallthrough
body (e.g. 0xBDFE `jmp 0xBE8D`). The bytes are the
string-compare call, `je +3` (taken on EQUAL, over
the transfer) and `jmp JOIN`: taken-first threading
into the body, so the source is the affirmative far
if

  if G0564 = 'EXIT' then begin <body> end;

with JOIN as the join. The `<>` reading is the
cross-unit tail row treating the transfer as opaque
body bytes. TPC must trampoline bodies past short
range somehow; the game bytes say it jumps taken
over a skip transfer.

Allowed deviations: TPC may instead thread the far
affirmative as `jne`-first with a body trampoline
(refuted if the probe emits `je +3 ; jmp` for a
~140-byte body); the join may need a label (refuted
if the probe join is a bare fallthrough). Landing
must not move the body split (the folded range adds
a head-to-JOIN edge where the db transfer had none).
