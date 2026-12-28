program BoolEval;
{ Short-circuit against full Boolean evaluation, and Boolean stores. }
var A, B, C: Boolean; I: Integer;

{$B-}
procedure Short;
begin
  if A and B then I := I + 1;
  if A or B then I := I + 2;
  C := (I > 1) and not B;
  if not (A and (I < 9)) or C then I := I + 4;
end;

{$B+}
procedure Full;
begin
  if A and B then I := I + 8;
  if A or B then I := I + 16;
  C := (I > 1) and not B;
  if A xor C then I := I + 32;
end;

procedure Run;
begin
  A := True;
  B := False;
  I := 0;
  Short;
  Full;
  WriteLn(I, ' ', C);
end;

begin
  Run;
end.
