program RANDFAR;
var A, B, W: Word;
begin
  repeat
  W := W + 100;
  W := W + 101;
  W := W + 102;
  W := W + 103;
  W := W + 104;
  W := W + 105;
  W := W + 106;
  W := W + 107;
  W := W + 108;
  W := W + 109;
  W := W + 110;
  W := W + 111;
  W := W + 112;
  W := W + 113;
  W := W + 114;
  W := W + 115;
  W := W + 116;
  W := W + 117;
  W := W + 118;
  W := W + 119;
  W := W + 120;
  W := W + 121;
  W := W + 122;
  W := W + 123;
    A := A + 1;
    B := B + 1;
  until (A > 32) and (B > 32);
end.
