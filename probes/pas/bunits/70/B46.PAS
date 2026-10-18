unit B46;
interface
function Test46: Boolean;
implementation
function GetDD46: Longint; assembler;
asm
  JMP @Skip
@Val:
  DD 666777
@Skip:
  MOV AX, WORD PTR @Val
  MOV DX, WORD PTR @Val+2
end;
function Test46: Boolean;
var
  L: Longint;
begin
  L := GetDD46;
  if L = 666777 then
    Test46 := True
  else
    Test46 := False;
end;
end.
