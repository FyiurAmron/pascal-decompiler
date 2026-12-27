program M;
uses TPDLOW;
var I: Word;
    C: Char;
begin
  I := 1;
  C := TPDLOW.Low.K0002[I][1];
  C := TPDLOW.Low.K0030[I][1];
  C := TPDLOW.Low.K005E[I][1];
end.
