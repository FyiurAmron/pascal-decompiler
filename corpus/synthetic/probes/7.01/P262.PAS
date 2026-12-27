program F9;
var G1, G2: string;
var GC: Char;
var I: Byte;
procedure Q(A0: string);
begin
end;
procedure Q3(A0: string; A1: string; A2: string);
begin
end;
procedure P(A0: string);
label Done, Loop;
var S, T, D, L1, L2: string;
var I2: Integer;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2; GC := 'c';
  G1 := Copy(A0, 1, I - 1);
  G2 := Copy(A0, I + 1, Length(A0));
  D := Copy(G1, I, 1);
  L2 := L1 + L2;
  Q(G1 + G2);
  Q3(GC, G1, G2);
  if G1 = 'q' then goto Done;
  I2 := 1;
Loop:
  L1 := Copy(G2, I, 1);
  L1 := L1 + L2;
  I2 := I2 + 1;
  if I2 <= 3 then goto Loop;
  D := Copy(A0, Succ(Succ(Length(T) + 6)), Length(A0) - 6 - Length(T));
Done: ;
end;
begin
  P('x');
end.
