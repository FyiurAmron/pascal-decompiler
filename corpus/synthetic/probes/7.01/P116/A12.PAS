unit A12;
interface
procedure P;
implementation
procedure Q(var X); near;
begin
end;
procedure P;
var
  V0: string[4];
  V1: Word;
begin
  Q(V0);
  Q(V1);
end;
end.
