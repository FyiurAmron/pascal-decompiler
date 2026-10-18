unit B37;
interface
function Test37: Boolean;
implementation
var
  W37: Word;
  N37: Word;
function Test37: Boolean;
var
  R: Word;
begin
  W37 := $1234;
  N37 := $ABCD;
  R := Word(Hi(W37));
  if R = $12 then
    Test37 := True
  else
    Test37 := False;
end;
end.
