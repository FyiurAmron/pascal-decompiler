program CS7;
var G: string; G8: string[8];
    B: Byte;
procedure P(S: string; I: Word); far;
var L: string[8];
begin
  L := G[I];
end;
begin
  P('abcdefghij', 3);
end.
