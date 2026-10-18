unit B29;
interface
function Test29: Boolean;
implementation
function Test29: Boolean;
var
  L: Longint;
  C: Integer;
  Ok: Boolean;
begin
  Ok := True;
  L := $12345678;
  C := 20;
  L := L shr C;
  if L <> Longint($123) then
    Ok := False;
  L := $12345678;
  C := 18;
  L := L shl C;
  if L <> 1507852288 then
    Ok := False;
  Test29 := Ok;
end;
end.
