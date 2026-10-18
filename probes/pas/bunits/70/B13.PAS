{$N+}
unit B13;
interface
function Test13: Boolean;
implementation
const
  C13 = Round(2.5);
function Test13: Boolean;
var
  R: Real;
  Rt: Longint;
begin
  R := 2.5;
  Rt := Round(R);
  if C13 = Rt then
    Test13 := True
  else
    Test13 := False;
end;
end.
