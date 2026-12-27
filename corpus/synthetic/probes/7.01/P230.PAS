program T1;

const
  TABLE: array[1..23] of string[1] = ('a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
    'k', 'l', 'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w',
    'y', 'z');

procedure P(A0, A1, A2: string; var A3, A4, A5: Word);
var
  I: Byte;
  Code: Word;
begin
  for I := 1 to 23 do
  begin
    if A0 = TABLE[I] then
      A3 := I;
    if A1 = TABLE[I] then
      A4 := I;
  end;
  Val(A2, A5, Code);
end;

var
  S0, S1, S2: string;
  W0, W1, W2: Word;

begin
  S0 := 'a';
  S1 := 'b';
  S2 := '12';
  P(S0, S1, S2, W0, W1, W2);
end.
