{ BOMBKI main body: an accumulator-form word copy
  (12 sites, e.g. 0xB421 reading G01D6 into G017E).
  Game bytes:

    mov ax, [1D6h]   ; A1
    mov [17Eh], ax   ; A3

  Allowed deviations: source/destination cells (any
  word/integer pair - the copy is sign-free), spelling
  direction (the A1/A3 accumulator pair only; general
  ModRM mov pairs are a separate shape). The unit row
  already converts this pair (probe WC in
  probes/py/wordcopy_goto_probe.py); the main-body
  caller is the only missing half. }

program W1;

var
  A, B: Integer;

begin
  A := 1;
  B := A;
end.
