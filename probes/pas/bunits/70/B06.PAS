unit B06;
interface
function Test06: Boolean;
implementation
procedure Dead06; assembler;
asm
  INT -1
end;
function Test06: Boolean;
begin
  Test06 := False;
end;
end.
