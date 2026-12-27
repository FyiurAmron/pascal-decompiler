program U2;
type R = record
  A: Word;
  F: string[8];
end;
var T: array[1..10] of R;
var I: Word;
var A, B: string;
var H: Word;
procedure P(I: Word); far;
var D: string;
begin
  repeat
  H := H + 100;
  H := H + 101;
  H := H + 102;
  H := H + 103;
  H := H + 104;
  H := H + 105;
  H := H + 106;
  H := H + 107;
  H := H + 108;
  H := H + 109;
  H := H + 110;
  H := H + 111;
  H := H + 112;
  H := H + 113;
  H := H + 114;
  H := H + 115;
  H := H + 116;
  H := H + 117;
  H := H + 118;
  H := H + 119;
  H := H + 120;
  H := H + 121;
  H := H + 122;
  H := H + 123;
  H := H + 124;
  until A = B;
end;
begin
  I := 3;
  P(I);
end.
