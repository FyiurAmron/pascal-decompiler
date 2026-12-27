program T;
var Y: array[1..3] of Integer; S: string;
procedure P(A: array of Integer); var I: Integer; begin for I := 0 to High(A) do WriteLn(A[I]) end;
procedure Q(var A: array of Integer); begin A[0] := High(A) end;
procedure R(const A: array of Char); begin Write(A[1]) end;
begin P(Y); Q(Y); R('abc') end.
