program R26;
var S, T: string;
procedure P(A0: string; var A1: string);
var
  L512: string;
  L513: Byte;
  L514: Byte;
label L8A70, L8B10;
begin
{ code-referenced Pascal short string at 899Ch }
{ code at 899Eh..8B56h }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  asm
    les di, [bp + 4]
    mov al, byte ptr es:[di]
    mov byte ptr [bp - 203h], al
    mov al, 1
    cmp al, byte ptr [bp - 203h]
    jbe @L8A66
    jmp L8B10
    @L8A66:
    mov byte ptr [bp - 201h], al
  end;
  goto L8A70;
  asm
    inc byte ptr [bp - 201h]
  end;
  L8A70:
  L512 := Copy(A0, L513, 1);
  if (L514 <> 0) and (L512 = ' ') then begin
    Delete(A0, L513, 1);
    asm
      mov al, byte ptr [bp - 201h]
      xor ah, ah
      dec ax
      mov byte ptr [bp - 201h], al
    end;
  end;
  if L512 = ' ' then L514 := 1;
  if L512 <> ' ' then L514 := 0;
  asm
    mov al, byte ptr [bp - 201h]
    cmp al, byte ptr [bp - 203h]
    je L8B10
    jmp L8A70
  end;
  L8B10:
  A1 := A0;
  asm
    les di, [bp + 4]
    cmp byte ptr es:[di], 0
    jbe @L8B50
    @L8B2D:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    jne @L8B46
    nop
    @L8B46:
    les di, [bp + 4]
    cmp byte ptr es:[di + 1], 20h
    je @L8B2D
    @L8B50:
  end;
  Delete(A1, 1, 1);
end;
begin
    S := 'abcdef'; P(S, T);
end.
