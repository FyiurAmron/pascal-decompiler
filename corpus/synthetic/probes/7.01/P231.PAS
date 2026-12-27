program S2;

type
  R = record
    F0: string[10];
    F1: string[100];
  end;

var
  T: array[1..20] of R;
  G: string;

procedure P(S: string);
var
  I: Word;
  A, B: string;
  J: Byte;
begin
  A := S;
  for I := 1 to 20 do
    if (T[I].F0 = '') or (T[I].F0 = A) then begin
      B := '';
      for J := 1 to Length(G) do
        B := B + Copy(G, J, 1);
      B := B + A + G;
      if B = A then
        B := G + A + B + G;
      B := Copy(B + B, 1, 10);
    end;
end;

begin
  G := 'g';
  P('p');
end.
