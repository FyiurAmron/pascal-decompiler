{ BOMBKI main body: a two-operation chain on one cell
  (1 site; the WriteLn above it prints `25 - G0190`,
  the matching energy delta). Game bytes:

    mov ax, [19Ch]   ; A1
    sub ax, 19h      ; 2D imm16
    add ax, [190h]   ; 03 ModRM
    mov [19Ch], ax   ; A3

  Allowed deviations: none on the operation order (the
  sub-then-add threading reads left-associative source
  only; `G019C + G0190 - 25` would load-add-sub instead).
  }

program W1;

var
  G, H: Integer;

begin
  G := 50;
  H := 3;
  G := G - 25 + H;
end.
