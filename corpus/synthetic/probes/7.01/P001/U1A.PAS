unit U1A;
interface
var V: array[0..17] of Byte;
implementation
var W0: Word absolute V;
begin
  V[0] := $77;
  W0 := $1111;
end.
