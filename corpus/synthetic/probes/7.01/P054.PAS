program CI8;
type R = record
  F0000: string[70];
end;
var Tab: array[1..5] of R;
    B: Byte;
    S: string[100];
procedure P;
begin
  WriteLn('procedure-run-literal-beta');
end;
begin
  B := 2;
  if False then Write('dead-pin-one-0123456789abcdef');
  if False then Write('dead-pin-two-0123456789abcdef0123456789');
  if False then Write('dead-pin-three-0123456789abcdef0123456789abcd');
  if False then Write('dead-pin-four-0123456789abcdef0123456789abcdef01');
  if False then Write('dead-pin-five-0123456789abcdef0123456789abcdef01234567');
  if False then Write('dead-pin-six-0123456789abcdef0123456789abcdef0123456789abcd');
  Tab[B].F0000 := '****';
  Tab[1].F0000 := '0001;1';
  S := 'miasto.are';
  P;
end.
