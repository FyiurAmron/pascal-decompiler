unit N6;

interface

type
  PEntry = ^TEntry;
  TEntry = record
    F0000: string;
  end;

var
  T: array[0..100] of PEntry;

procedure P(A0: Byte; A1, A2: string; A3: string);

implementation

procedure P(A0: Byte; A1, A2: string; A3: string);
var
  K: Word;
begin
  K := 1;
  while (T[K]^.F0000 = A2) or (K = 100) do
    Inc(K);
end;

end.
