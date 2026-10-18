{$N-}
unit B11;
interface
function Test11: Boolean;
implementation
function Test11: Boolean;
var
  S: String;
  R: Real;
begin
  R := 10.5;
  Str(R:5:0, S);
  if S = '   11' then
    Test11 := True
  else
    Test11 := False;
end;
end.
