unit PARREL3;
interface
procedure P(I: Integer; W: Word);
implementation
procedure P(I: Integer; W: Word);
begin
  if I = -2 then WriteLn('a');
  if I <= -200 then WriteLn('b');
  if I > -30 then WriteLn('c');
  if W = 500 then WriteLn('d');
end;
end.
