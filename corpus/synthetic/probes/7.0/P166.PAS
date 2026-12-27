program Y10;
begin
  asm
    mov ax, word ptr es:[bx]
    mov ax, word ptr ss:[bp + 2]
    mov ax, word ptr ds:[0100h]
    mov ax, word ptr cs:[bx]
  end;
end.
