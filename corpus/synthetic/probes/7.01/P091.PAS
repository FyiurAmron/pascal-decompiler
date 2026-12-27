program G1;
procedure P; far;
var L: string;
var F: Text;
label Done;
begin
  Assign(F, 'x');
  Reset(F);
  repeat
    ReadLn(F, L);
    if L = '' then goto Done;
    WriteLn(F, L);
  until L = '@';
Done:
end;
begin
  P;
end.
