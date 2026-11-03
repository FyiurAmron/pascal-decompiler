{ BOMBKI main body: the outermost game loop closes
  with a far repeat exit (1 site at 0xF5B7, the last
  body block). Game bytes:

    cmp [1D6h], 0C1h ; 81 3E D6 01 C1 00
    je EXIT         ; 74 03 (taken-meaning `=`)
    jmp TOP         ; E9 2E BB (back to 0xB0F0)
    EXIT: (body end, the peeled Halt epilogue)

  Allowed deviations: none (single site). The shape is
  the textbook far repeat end (probes RPFAR6/RPFARSI6
  in probes/py/repfar_probe.py); only the quarter-span
  cap declines it, since the main loop spans the whole
  body. A repeat ending at the body end IS the main
  loop, so the cap exempts it; the remaining sanity
  checks (no leaving jumps, labels within, no clash)
  still guard. }

program W1;

var
  D: Integer;

begin
  D := 0;
  repeat
    D := D + 1;
  until D = 193;
end.
