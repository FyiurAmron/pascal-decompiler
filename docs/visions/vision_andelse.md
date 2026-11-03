{ BOMBKI main body: an and-leg fused into an
  if/else head (1 site at 0x2886). Game bytes:

    cmp word ptr [194h], 0 ; 83 3E (G0194 > 0 ?)
    jle ELSE              ; 7E 73 (-> 0x2900)
    cmp word ptr [1CEh], 55h ; 83 3E (G01CE < 85 ?)
    jge ELSE              ; 7D 6C (-> 0x2900, same)
    THEN: G01CE := ...; WriteLn(...)
    jmp JOIN              ; EB 1C (trailing skip)
    ELSE (0x2900): WriteLn('ALBO MASZ...')
    JOIN (0x291C): next dispatch head

  Both legs skip to the same else start: TPC's
  `and` lowering inside an if/else (probe AE1).
  The fold extends the outer condition with the
  inner leg and starts the then-body after it;
  both transfers regenerate from the rendered
  condition like the MX and-chain heads. The
  trailing skip stays the distinguisher, and the
  L2900 label dissolves with its last user. }

program W1;

var
  A: Integer;
  B: Integer;
  W: Word;

begin
  A := 3;
  B := 60;
  W := 0;
  if (A > 0) and (B < 85) then W := 1 else W := 2;
end.
