program G1P;

{$V-}

uses G1U;

var
  F: Text;

procedure Q;
var
  X, Y, Z: Byte;
  A: string[70];
  B: string[71];
begin
  Y := 1;
  Z := 2;
  A := 'x';
  P(True, 'lit' + A, B);
  P(False, A, A);
  repeat
    ReadLn(F, A);
  until A = B;
end;

begin
  Assign(F, 'f');
  Reset(F);
  Q;
end.
