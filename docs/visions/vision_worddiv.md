{ BOMBKI PREFIX_11 span: a signed word divide by a
  constant (2 identical sites). Game bytes:

    mov ax, [1ACh]   ; A1
    cwd              ; 99 (signed: G01AC is Integer)
    mov cx, 4        ; B9 imm16
    idiv cx          ; F7 F9
    mov [1ACh], ax   ; A3

  Allowed deviations: divisor constant (any imm16 the
  mov-cx form spells), dividend cell. The cwd/idiv pair
  reads Integer only: a Word quotient never takes this
  form (probe DV0), which this row never matches. }

program W1;

var
  I: Integer;

begin
  I := 100;
  I := I div 4;
end.
