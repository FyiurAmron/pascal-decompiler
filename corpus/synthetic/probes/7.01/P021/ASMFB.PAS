unit ASMFB;
interface
procedure PPub(A: Word);
implementation
procedure PPub(A: Word); assembler;
asm
  push bp
  mov bp, sp
  mov ax, [bp + 6]
  pop bp
  retf 2
end;
procedure PPriv(A: Word); far; assembler;
asm
  push bp
  mov bp, sp
  mov ax, [bp + 6]
  pop bp
  retf 2
end;
begin
end.
