unit RD;
interface
procedure P; far;
implementation
var T: Text; S: string; C: Char;
procedure P;
begin
  Read(T, S);
  ReadLn(T, S);
  Read(T, C);
  ReadLn(S);
end;
end.
