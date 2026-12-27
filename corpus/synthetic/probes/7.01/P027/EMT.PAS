unit EMT;
interface
procedure P; far;
implementation
var S: string; G: Integer;
procedure P;
begin
  if S <> 'aa' then ;
  if S <> 'bb' then ;
  if S = 'cc' then G := 1 else G := 2;
end;
end.
