unit UC1;
interface
function F(X: Word): string;
procedure P;
var S, D: string;
implementation
function F(X: Word): string;
begin
  F := 'q';
end;
procedure P;
begin
  S := 's';
  D := S + F(3) + ';';
end;
begin
end.
