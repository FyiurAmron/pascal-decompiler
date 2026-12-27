unit BAUNIT;
interface
var VW: Word;
procedure Q;
implementation
procedure Q;
begin
end;
begin
  asm
    mov ax, VW
    mov ax, offset VW
    mov ax, SEG VW
    call Q
    mov ax, Seg0040
    mov ax, 0123h
  end;
end.
