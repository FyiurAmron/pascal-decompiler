{ BOMBKI PREFIX_11 span: a three-term sum with the
  constant folded through inc (1 site; the WriteLn below
  it prints `G018C + 2`, the matching gain). Game bytes:

    mov ax, [1AEh]   ; A1
    add ax, [18Ch]   ; 03 ModRM
    inc ax           ; 40
    inc ax           ; 40
    mov [1AEh], ax   ; A3

  Allowed deviations: the constant tail (single inc for
  +1, dec pairs for negatives - each probed separately
  before the row takes it). }

program W1;

var
  D, S: Integer;

begin
  D := 50;
  S := 3;
  D := D + S + 2;
end.
