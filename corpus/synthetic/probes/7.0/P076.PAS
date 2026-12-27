program FL;
var GF: Text; GS: string;
procedure P; far;
var F: Text; S: string[15];
begin
  S := 'x.dat';
  Assign(F, S); Rewrite(F); Close(F);
  Assign(GF, S); Close(GF);
  Assign(F, GS); Reset(F); Close(F);
end;
begin
  P;
end.
