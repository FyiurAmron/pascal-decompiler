program SIGSTR;
var S: string;
label L;
function EN(A, B: string): Boolean;
begin
  EN := A = B;
end;
function EF(A, B: string): Boolean; far;
begin
  EF := A = B;
end;
begin
  S := 'ABCDEF';
  if S = 'XYZ' then goto L;
  if EN(S, 'XYZ') then goto L;
  if EF(S, 'XYZ') then goto L;
L:
end.
