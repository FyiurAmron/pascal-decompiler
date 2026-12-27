unit IIU;
{$G+}{$S-}
interface
procedure HANDLER; interrupt;
procedure AFTER; far;
procedure HANDLER2; interrupt;
implementation
var W: Word;
procedure HANDLER;
begin
  asm
    mov ax, W
    inc ax
    mov W, ax
  end;
end;
procedure AFTER;
begin
  W := W + 2;
end;
procedure HANDLER2;
begin
  asm
    mov ax, 1
    mov cx, ax
  end;
end;
end.
