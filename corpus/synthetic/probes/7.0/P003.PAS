program ALLOC;
type
  PRec = ^TRec;
  TRec = record
    N: Word;
    S: string[10];
  end;
var
  P, Q: PRec;
  T: array[0..3] of PRec;
  I: Word;
begin
  New(P);
  New(Q);
  New(T[I]);
  Dispose(P);
  Dispose(Q);
  Dispose(T[I]);
end.
