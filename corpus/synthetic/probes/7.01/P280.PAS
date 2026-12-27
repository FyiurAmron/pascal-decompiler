program VN5;
var G, H: Integer;
var F: Text;
label NEXT, L;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 1;
  H := 1;
  if (G < 700) or (H <> 1) then goto NEXT;
  goto L;
  H := H + 2;
NEXT:
  H := H + 3;
L:
  H := H + 4;
end.
