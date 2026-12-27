unit R1;
interface
var F: Text;
procedure P(var A3: string);
implementation
procedure P(var A3: string);
begin
  ReadLn(F, A3);
end;
end.
