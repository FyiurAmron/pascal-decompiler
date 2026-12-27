program V3;
{$V-}
var G80: string[80];
var G: string;
procedure Q(var s: string);
begin
  s := 'x';
end;
begin
  G80 := 'qv';
  Q(G80);
end.
