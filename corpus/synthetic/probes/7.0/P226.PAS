program CONST2;
var G: string[40];
procedure P;
const a: string[3] = 'AAA';
      b: string[3] = 'BBB';
begin
  Insert(a, G, 1);
  Insert(b, G, 1);
end;
begin
  P;
  Writeln(G);
end.
