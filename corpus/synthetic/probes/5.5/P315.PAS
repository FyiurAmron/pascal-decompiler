program UsesUnit;
{ Calls a unit with far procedures and initialization. }
uses Shapes;
{$F+}
procedure FarLocal(N: Integer);
begin
  Add(N);
end;
{$F-}
procedure Run;
begin
  Add(5);
  FarLocal(Twice(4));
  WriteLn(Count);
end;

begin
  Run;
end.
