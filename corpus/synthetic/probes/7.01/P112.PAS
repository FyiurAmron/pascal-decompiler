program JPRB;
var
  L1: LongInt;
  W1, W2: Word;
procedure P1; far;
begin
  if L1 < 0 then W2 := 1;
end;
procedure P2; far;
begin
  if L1 > $C7 then W2 := 1;
end;
procedure P3; far;
begin
  if L1 < -10 then W2 := 1;
end;
procedure P4; far;
begin
  if L1 = 0 then W2 := 1;
end;
procedure P5; far;
label LE;
begin
  if L1 <> 0 then goto LE;
  W2 := 2;
LE:
end;
procedure P6a; far;
begin
  repeat
    W2 := W2 + 1;
  until W2 <> 13;
end;
procedure P6b; far;
label LT;
begin
LT:
  W2 := W2 + 1;
  if W2 = 13 then goto LT;
end;
procedure P7; far;
label LE;
begin
  if W1 = 5 then goto LE;
  W2 := W2 + 100;
  W2 := W2 + 101;
  W2 := W2 + 102;
  W2 := W2 + 103;
  W2 := W2 + 104;
  W2 := W2 + 105;
  W2 := W2 + 106;
  W2 := W2 + 107;
  W2 := W2 + 108;
  W2 := W2 + 109;
  W2 := W2 + 110;
  W2 := W2 + 111;
  W2 := W2 + 112;
  W2 := W2 + 113;
  W2 := W2 + 114;
  W2 := W2 + 115;
  W2 := W2 + 116;
  W2 := W2 + 117;
  W2 := W2 + 118;
  W2 := W2 + 119;
  W2 := W2 + 120;
  W2 := W2 + 121;
  W2 := W2 + 122;
  W2 := W2 + 123;
  W2 := W2 + 124;
  W2 := W2 + 125;
  W2 := W2 + 126;
  W2 := W2 + 127;
  W2 := W2 + 128;
  W2 := W2 + 129;
  W2 := W2 + 130;
  W2 := W2 + 131;
  W2 := W2 + 132;
  W2 := W2 + 133;
  W2 := W2 + 134;
  W2 := W2 + 135;
  W2 := W2 + 136;
  W2 := W2 + 137;
  W2 := W2 + 138;
  W2 := W2 + 139;
LE:
end;
begin
  P1;
  P2;
  P3;
  P4;
  P5;
  P6a;
  P6b;
  P7;
end.
