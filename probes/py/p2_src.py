"""TPC 7.0 codegen probe sources for the P2 statement patterns (no side effects)."""

P2A = """program P2APRB;
var
  G0564: string;
  G0668: Word;
  G01D6: Word;
procedure P2A;
const
  C0 = 'ZABIJ OWCZAREK';
begin
  if G0564 = C0 then
    if G0668 = G01D6 then
      G0668 := 0;
end;
begin
  P2A;
end.
"""

P2B = """program P2BPRB;
var
  G07A2: Text;
procedure P2B;
const
  C1 = 'GDY NAGLE!!!! NIEBIOSA SIE OTWIERAJA';
begin
  writeln(G07A2, C1);
end;
begin
  P2B;
end.
"""
