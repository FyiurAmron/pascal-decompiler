program Locals;
{ Procedures with locals, with stack checking on and off. }
var G: Integer;

{$S+}
procedure Checked;
var A, B: Integer;
begin
  A := 5;
  B := A;
  G := B;
end;

{$S-}
procedure Unchecked;
var A, B: Integer;
begin
  A := G;
  B := A + 1;
  G := B;
end;

procedure Buffer;
var A: array[1..200] of Byte; B: Byte;
begin
  A[7] := 9;
  B := A[7];
  G := G + B;
end;

{$S+}
procedure Run;
begin
  Checked;
  Unchecked;
  Buffer;
  WriteLn(G);
end;

begin
  Run;
end.
