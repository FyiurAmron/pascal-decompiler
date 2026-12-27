unit A4;
interface
var Tail: array[0..27] of Byte;
var Anchor: array[0..5] of Byte;
var W: array[1..30] of Integer absolute Anchor;
procedure PW(I: Byte);
procedure PR(I: Byte);
implementation
procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;
procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;
end.
