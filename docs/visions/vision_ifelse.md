{ BOMBKI main body: three far if/else folds over the
  loot flag G01D2 (0xB3E5, 0xB6AC, 0xB875), currently
  the "nested small heads" (each trailing jump lands
  past the then-only join). Game bytes (site A):

    cmp [1D2h], 0  ; 83 3E D2 01 00
    je MID        ; 74 03 (taken into BODY)
    jmp ELSE      ; E9 23 01 (far: else is ~290 on)
    BODY: G005A := 0; G0212 := Random(15); WriteLn...;
      three nested and-if loots (all Pascal already)
    jmp JOIN      ; EB 05 (trailing: skips the else)
    ELSE: G01D2 := 0
    JOIN: (falls into the repeat tail)

  Allowed deviations: condition cell/constant (je-over
  only), body statements, else statements (sites A/B
  take one, site C takes `G01D2 := 0; G01D6 := 11;`),
  transfer distances (header E9, trailing EB or E9 by
  range). The trailing jump is the distinguisher: a
  then-only far lowering has no jump between body and
  join. Body and else validate like then-only bodies
  (no leaving jumps, labels joined from within); the
  else start takes no outside edge (it carries no
  label), while the join keeps its label as before. }

program W1;

var
  F, D: Integer;
  W: Word;

begin
  F := 0;
  D := 14;
  W := 0;
  if F = 0 then begin
    W := W + 100;
    W := W + 101;
  end else begin
    F := 0;
    D := 11;
  end;
  W := W + 1;
end.
