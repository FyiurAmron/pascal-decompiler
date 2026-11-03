{ BOMBKI pre-entry spans: a bare near call (E8 rel16, no
  setup pushes) to another main-procedure span start. Game
  bytes (12 sites, e.g. 0x6A20 -> 0x4F53):

    lcall 0x1c71, 0x701   ; WriteLn shapes ahead (claimed)
    lcall 0x1c71, 0x5dd
    lcall 0x1c71, 0x291
    call  0x4f53          ; e8 30 e5 (bare, 3 bytes)

  Allowed deviations: preceding statement shapes, call
  direction (earlier piece only - later pieces are
  undeclared at the call site), callee const-run
  presence (spliced callees re-pool it, so the procedure
  entry is the span start; unspliced callees keep the
  assembler `call NAME + Kh` form). A consecutive push
  behind the call is an argument the bare form cannot
  spell and stays BASM. }

program W1;

{$S-}

procedure Callee;
begin
  WriteLn('x');
end;

procedure Caller;
begin
  WriteLn('y');
  Callee;
end;

begin
  Caller;
end.
