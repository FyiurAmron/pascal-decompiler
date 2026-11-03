{ BOMBKI main body: a strength-reduced multiply-add
  (1 site, inside the sleep-recovery room). Game bytes:

    mov ax, [18Ch]   ; A1 (multiplicand first)
    shl ax, 1        ; D1 E0
    add ax, [19Ch]   ; 03 ModRM
    mov [19Ch], ax   ; A3

  Allowed deviations: the add association (TPC evaluates
  the multiply term first either way, so `G + H * 2`
  lowers identically; the row renders the threading
  order `H * 2 + G`). The shl count pins the factor 2.
  }

program W1;

var
  G, H: Integer;

begin
  G := 50;
  H := 3;
  G := H * 2 + G;
end.
