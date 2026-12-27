program GPSP;
{$G+}{$S+}
var W: Word;
procedure NL;
var A, B: Integer;
begin
  A := 1; B := A + 2; W := W + B;
end;
procedure N0;
begin
  W := W + 1;
end;
procedure FL; far;
var A, B: Integer;
begin
  A := 3; B := A + 4; W := W + B;
end;
procedure F0; far;
begin
  W := W + 2;
end;
procedure OUTP;
var X: Integer;
  procedure INP;
  var Y: Integer;
  begin
    Y := X + 1; W := W + Y;
  end;
begin
  X := 5; INP;
end;
begin
  NL; N0; FL; F0; OUTP;
end.
