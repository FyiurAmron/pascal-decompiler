program Params;
{ Value and var parameters of several sizes. }
type Name = string[10];
var
  I: Integer;
  L: LongInt;
  B: Byte;
  S: Name;

procedure ByValue(A: Integer; C: Byte; D: LongInt);
begin
  I := A + C;
  L := D;
end;

procedure ByVar(var A: Integer; var C: Byte; var D: LongInt);
begin
  A := A + 1;
  C := 4;
  D := D + A;
end;

procedure Text1(T: Name; var U: Name);
begin
  U := T;
end;

procedure Run;
begin
  B := 2;
  ByValue(10, B, 70000);
  ByVar(I, B, L);
  Text1('abc', S);
  WriteLn(I, ' ', B, ' ', L, ' ', S);
end;

begin
  Run;
end.
