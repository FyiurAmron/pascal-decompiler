program OR4;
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
  if ((G >= 700) and (B = 1))
     or ((G >= B + 735) and (B > 3)) then begin
    H := H + 9;
  end;
LEVEL:
  H := H + 3;
end.
