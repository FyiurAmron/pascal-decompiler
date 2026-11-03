{ BOMBKI main body: a string compare whose jne jumps
  exactly over a near transfer to the body end (8 sites,
  e.g. 0xB385 reading G0564 against the 'WYJSCIE'
  record at cs:0x8CD8). Game bytes:

    mov di, 0x564 ; push ds ; push di
    mov di, 0x8cd8 ; push cs ; push di
    lcall 0x1c71, 0x9d7
    jne +3
    jmp 0xf5c2 (= body end, the peeled Halt epilogue)

  Allowed deviations: compared variable, literal record,
  helper entry (any string-equality core), jump polarity
  (`je`-over reads the `<>` form). The transfer must name
  the body end exactly; mid-body transfers stay on their
  current rows. }

program W1;

var
  S: string;

begin
  S := 'a';
  if S = 'WYJSCIE' then Exit;
  WriteLn(S);
end.
