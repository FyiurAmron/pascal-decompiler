program CS5;
var G, H, K: Integer;
var F: Text;
label L, NEXT, BACK;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 1;
  H := 1;
  K := 1;
  case H of
    1: ;
  else
    goto NEXT;
  end;
NEXT:
  H := H + 2;
L:
  H := H + 3;
end.
