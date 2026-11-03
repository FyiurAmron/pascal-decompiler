{ BOMBKI PREFIX_05 (plain span 36F4h): a word copy
  the plain path never spelled (1 site at 0x37DC).
  Game bytes:

    mov ax, [664h]  ; A1
    mov [19Ch], ax  ; A3

  Allowed deviations: source/destination word cells
  (the shared word_copy shape, probe WC in
  probes/py/wordcopy_goto_probe.py - Word and Integer
  pairs alike). The arm mirrors the plain const arm:
  both sides must name word/integer globals. }

program W1;

var
  D, S: Integer;

begin
  S := 7;
  D := S;
end.
