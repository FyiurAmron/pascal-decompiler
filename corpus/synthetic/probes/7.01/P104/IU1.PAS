unit IU1;
{$G+}{$S-}
interface
procedure PA; far;
implementation
var G: Pointer;
procedure QP;
begin
  G := Ptr($1234, $5678);
end;
procedure PA;
begin
  QP;
end;
begin
  GetMem(G, $FFC);
  QP;
end.
