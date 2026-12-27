unit CRTU;
interface
procedure P; far;
procedure Q; far;
implementation
uses Crt;
var W, W2: Word; B: Byte; I: Integer;
procedure P;
begin
  ClrScr;
  NoSound;
  Delay(5000);
  Sound(200);
  TextColor(14);
end;
procedure Q;
begin
  Delay(W);
  Sound(W);
  TextColor(B);
  TextBackground(B);
  TextBackground(W2);
  Delay(I);
  Sound(I);
  TextColor(I);
  TextBackground(I);
end;
end.
