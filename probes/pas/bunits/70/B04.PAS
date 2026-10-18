unit B04;
interface
function Test04: Boolean;
implementation
function Test04: Boolean;
var
  X, R: Integer;
begin
  X := 2;
  R := 0;
  case X of
    1..3: R := 1;
    2..4: R := 2;
  end;
  if R = 1 then
    Test04 := False
  else
    Test04 := True;
end;
end.
