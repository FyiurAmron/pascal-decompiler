program CALLC;
{$S-}
procedure Q; assembler;
asm
  mov ax, 1234h
end;
procedure P; assembler;
asm
  mov bx, 1
end;
begin
  P;
  Q;
end.
