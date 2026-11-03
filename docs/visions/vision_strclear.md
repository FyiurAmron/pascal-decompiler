{ BOMBKI main body: clearing a string by zeroing its
  length byte (1 site at 0xEC2E, inside the ZDEJMUJ
  begin-block; the two unit twins already fold through
  the unit row). Game bytes:

    mov byte ptr [264h], 0 ; C6 06 64 02 00

  Allowed deviations: target string cell. Only value 0
  takes this row (a nonzero length byte is not an
  assignment spelling); non-string cells stay on their
  current rows. }

program W1;

var
  S: string;

begin
  S := 'SYF';
  S := '';
end.
