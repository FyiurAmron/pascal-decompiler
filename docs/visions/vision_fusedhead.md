{ BOMBKI main body: a numeric dispatch head whose
  je jumps exactly over a near transfer past a room
  block (~24 sites, e.g. 0xB252 reading G01D6 against
  14 with the transfer to 0xB521). Game bytes:

    cmp word [1D6h], 0Eh   ; 83 3E
    je +3                  ; 74 03
    jmp 0xB521             ; E9 (room end)
    <room statements...>
    0xB521: <next head>

  Allowed deviations: compared cell, constant, transfer
  target (any room end the body span reaches). The room
  may exit early (`Exit` to the peeled epilogue) but no
  jump may otherwise leave it, and none may enter past
  the head. Probe COND1 in probes/py/cond1_probe.py
  proves the je-over-jmp far lowering; the unit renderer
  already converts this class (BOMBKI 73CAh noted the
  main-body gap). }

program W1;

var
  Room: Integer;

begin
  Room := 13;
  if Room = 13 then WriteLn('small');
  if Room = 14 then begin
    WriteLn('TEN POKOJ JEST CALY ZAJETY');
    WriteLn('PRZEZ WIELKIEGO PAJAKA');
    WriteLn('NIE MA WYJSCIA MUSZE');
    WriteLn('WALCZYC.');
  end;
end.
