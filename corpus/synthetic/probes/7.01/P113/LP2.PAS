unit LP2;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label Fwd, Back, Fin;
begin
  W := 5;
  asm
    cmp W, 10
    jne Fwd
    cmp W, 20
    jne Back
  end;
  W := W + 1;
Back:
  asm
    cmp W, 30
    jne Fin
  end;
  W := W + 2;
  asm
    jmp Fin
  end;
  W := W + 3;
Fin:
  asm
    mov ax, W
  end;
  W := W + 4;
Fwd:
  asm
    mov bx, W
  end;
end;
end.
