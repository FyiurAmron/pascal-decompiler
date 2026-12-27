program T7;
type TRec = record F0000: string[70]; end;
var D, S, F: string;
var GA: array[1..5] of string[70]; GI: Byte;
var GT: array[1..5] of TRec;
procedure P;
var A: array[1..14] of string[8]; I: Byte;
var L1, L2: Byte;
var TF: Text;
label L08F2;
begin
  D := Concat(S, Copy(F, 3, Length(F)));
end;

begin
    S := 'abcdefgh'; F := 'xy'; GI := 3; P;
end.
