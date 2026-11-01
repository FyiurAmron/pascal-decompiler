{ BOMBKI PREFIX_05 at 0x37C2: two numeric ifs with
  direct-mem imm stores plus an accumulator-form word
  copy. Game bytes:

    cmp word [248h],1    ; 83 3E
    jne L37CF
    mov word [24Ah],32h  ; C7 06
    cmp word [248h],1
    jle L37DC
    mov word [24Ah],0C8h
    mov ax,[664h]        ; A1
    mov [19Ch],ax        ; A3

  Allowed deviations: compare polarity spellings,
  accumulator vs general mov forms, operand widths. }

program W1;

var
  A: Integer;
  B: Word;
  C, D: Word;

begin
  if A = 1 then B := 50;
  if A > 1 then B := 200;
  C := D;
end.
