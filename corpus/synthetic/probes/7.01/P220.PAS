var W: Word;
procedure LOAD; assembler;
asm
  mov ax, seg W
  mov ds, ax
end;
begin
  LOAD;
end.
