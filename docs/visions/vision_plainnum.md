{ BOMBKI PREFIX_05 (plain span 36F4h): two numeric
  ifs the chunk numeric family never reached (plain
  addresses were filtered out). Game bytes:

    cmp [248h], 1  ; 83 3E 48 02 01
    jne L37CF     ; 75 06 (skip-meaning `=`)
    G024A := 50
    L37CF:
    cmp [248h], 1  ; 83 3E 48 02 01
    jle L37DC     ; 7E 06 (skip-meaning `>`)
    G024A := 200
    L37DC:

  Allowed deviations: none beyond the shared num_cond
  rows (probes COND1/COND2 map every row already). The
  fix shares the chunk numeric emission with plain
  pieces: numeric conditions own no string records, so
  none of the hoisting rules that keep the other
  families apart apply. Both joins dissolve with their
  labels. }

program W1;

var
  Q, N: Integer;

begin
  Q := 2;
  if Q = 1 then N := 50;
  if Q > 1 then N := 200;
end.
