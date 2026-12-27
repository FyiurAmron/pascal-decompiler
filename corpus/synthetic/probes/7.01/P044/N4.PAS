unit N4;
interface
function F(X: Word): string;
procedure P(A2: Word; var A3: Byte);
implementation
function F(X: Word): string;
var T: string;
begin
  Str(X, T);
  F := T;
end;

procedure P(A2: Word; var A3: Byte);
var S: string;
begin
  S := '';
  if S = F(A2) then A3 := 1;
end;
end.
