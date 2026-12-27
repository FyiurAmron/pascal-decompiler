unit ORE;
interface
procedure P; far;
implementation
var S: string; T: Text; G: Integer;
procedure P;
begin
  if (S = 'aa') or (S = 'bb') or (S = 'cc') then G := 1 else G := 2;
  WriteLn(T, 'after');
end;
end.
