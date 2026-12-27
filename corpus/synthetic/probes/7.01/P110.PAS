program IOR5;
{$G+}{$I-}{$S-}
var F: file;
    A, B, C, D: Word;
begin
  Assign(F, 'x');
  Reset(F, 1);
  if IOResult = 0 then
  begin
    A := 1;
    B := A + 2;
    C := B + 3;
    D := C + 4;
    A := D + 5;
    B := A + 6;
  end;
  A := 0;
end.
