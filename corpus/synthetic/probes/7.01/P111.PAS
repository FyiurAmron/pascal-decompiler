program JENEAR;
var W: Word;
label L1;
begin
  W := 1;
  if W = 1 then goto L1;
  if W = 2 then W := W + 12;
L1:
  W := W + 12;
end.
