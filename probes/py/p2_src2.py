"""TPC 7.0 codegen probes for the remaining P2 constructs (no side effects)."""
P2C = """program P2CPRB;
var
  G019E: Word;
  G0216: Word;
  G021A: LongInt;
  G07A2: Text;
procedure P2C;
const
  C0 = 'Z GRUBEGO PORTFELA ZEBRAKA WYCIAGASZ BONUS !!! ';
  C1 = ' MONET!';
begin
  G019E := Random(100);
  if G019E < 35 then
    if G0216 = 0 then
    begin
      writeln(G07A2, C0, G019E, C1);
      G0216 := G0216 - 10;
    end;
  G021A := G021A + G019E;
end;
begin
  P2C;
end.
"""
