program Sets;
{ Set constants, membership, union, difference, comparison. }
type Digits = set of 0..9; Letters = set of Char;
var D, E: Digits; L: Letters; C: Char; N: Integer;
procedure Run;
begin
  D := [1, 3, 5];
  E := D + [2];
  E := E - [1];
  N := 0;
  if 3 in E then N := N + 1;
  if D * E = [3, 5] then N := N + 2;
  if D <= E then N := N + 4;
  L := ['a'..'f', 'x'];
  C := 'c';
  if C in L then N := N + 8;
  if C in ['0'..'9', 'c'] then N := N + 16;
  L := L + [C];
  WriteLn(N);
end;

begin
  Run;
end.
