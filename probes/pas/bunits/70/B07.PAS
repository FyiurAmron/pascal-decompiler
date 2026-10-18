{$N+}
unit B07;
interface
function Test07: Boolean;
implementation
procedure Dead07; assembler;
asm
  FADD ST, ST(123456)
end;
function Test07: Boolean;
begin
  Test07 := False;
end;
end.
