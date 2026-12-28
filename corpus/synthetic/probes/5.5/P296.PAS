program NoLocals;
{ Procedures without locals, with stack checking on and off. }
var G: Integer;

{$S+}
procedure Checked;
begin
  G := 1;
end;

{$S-}
procedure Unchecked;
begin
  G := G + 2;
end;

procedure Param(A: Integer);
begin
  G := G + A;
end;

{$S+}
begin
  Checked;
  Unchecked;
  Param(3);
  WriteLn(G);
end.
