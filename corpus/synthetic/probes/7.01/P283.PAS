program OR8;
var B: ShortInt;
var G, H: Integer;
var F: Text;
label LEVEL;
begin
  Assign(F, 'x');
  Rewrite(F);
  B := 1;
  G := 1;
  H := 1;
  if ((B > 8) and (G >= B + 735 + B)) then begin
    H := H + 9;
  end;
LEVEL:
  H := H + 3;
end.
