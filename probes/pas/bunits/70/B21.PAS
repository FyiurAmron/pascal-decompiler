unit B21;
interface
function Test21: Boolean;
implementation
type
  E21 = (A21, EV21, C21);
function Test21: Boolean;
var
  W: Word;
begin
  W := 256;
  if E21(W) in [A21] then
    Test21 := False
  else
    Test21 := True;
end;
end.
