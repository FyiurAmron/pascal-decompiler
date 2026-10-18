{$N+}
unit B01;
interface
function Test01: Boolean;
implementation
function Test01: Boolean;
var
  C: Comp;
  S: String;
  Code: Integer;
begin
  Val('9223372036854775807', C, Code);
  if Code <> 0 then
    Test01 := False
  else
  begin
    Str(C:19:0, S);
    if S = '9223372036854775807' then
      Test01 := True
    else
      Test01 := False;
  end;
end;
end.
