unit G4;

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
label Again, Test, Test2, Done;
var
  K: Word;
begin
  K := 1;
  goto Test;
Again: Inc(K);
Test: if T[K]^.F0000 <> A2 then goto Test2;
  goto Done;
Test2: if K <> 100 then goto Again else goto Done;
Done:
end;

end.
