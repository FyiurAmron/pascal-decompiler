unit T1;
interface
type Rec = record
  B: Byte;
  Pad: array[1..33] of Byte;
end;
var F: Text;
var T: array[1..40] of Rec;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  Read(F, T[I].B);
end;
end.
