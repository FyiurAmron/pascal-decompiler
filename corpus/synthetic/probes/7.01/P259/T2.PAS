unit T2;
interface
var F: Text;
var W: array[1..40] of Word;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  Write(F, W[I]);
end;
end.
