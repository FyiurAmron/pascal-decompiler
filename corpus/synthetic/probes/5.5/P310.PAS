program IntMath;
{ Integer and Word mul, div, mod, shifts, logic and Byte widening. }
var I, J: Integer; W, V: Word; B: Byte;

function Mix(A, C: Integer): Integer;
var T: Integer;
begin
  T := (A - C) * (A + C);
  Mix := T div C + T mod C;
end;

procedure Run;
begin
  I := 100; J := 7; W := 50000; B := 3;
  J := I * J;
  J := J div 3;
  I := J mod 10;
  W := W div 7;
  V := W mod 16;
  W := W * 8;
  V := V shl 3;
  W := W shr 2;
  V := W shr B;
  I := I shl B;
  I := (I and $FF) or 1;
  J := J xor I;
  J := not J;
  I := Mix(20, I);
  Inc(I);
  Dec(J, 3);
  I := I + B * 2;
  WriteLn(I, ' ', J, ' ', W, ' ', V);
end;

begin
  Run;
end.
