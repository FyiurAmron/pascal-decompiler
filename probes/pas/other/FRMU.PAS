{ rebuilt partner unit for frm_prog.pas }
{ the frm probe's draft parameter types (string[20], array[0..9] of Byte)
  are rejected by TP 7.0 (Errors 89/54), so PCap takes the capped-string
  alias and the array parameters are open arrays }
unit FRMU;
interface
type
  S20 = string[20];
procedure POpen(S: string);
procedure PCap(S: S20);
procedure PVar(var S: string; X: Word);
procedure PMix(X: Word; S: string; Y: Byte);
procedure PArr(X: Word; B: array of Byte);
procedure PBoth(S: string; B: array of Byte);
procedure POdd(B: array of Byte);
procedure PWords(A: Word; B: Word; C: Byte);
implementation
procedure POpen(S: string);
begin S := S; end;
procedure PCap(S: S20);
begin S := S; end;
procedure PVar(var S: string; X: Word);
begin X := X; S := S; end;
procedure PMix(X: Word; S: string; Y: Byte);
begin X := X; Y := Y; end;
procedure PArr(X: Word; B: array of Byte);
begin X := X; if High(B) >= 0 then B[0] := 0; end;
procedure PBoth(S: string; B: array of Byte);
begin if High(B) >= 0 then B[0] := 0; end;
procedure POdd(B: array of Byte);
begin if High(B) >= 0 then B[0] := 0; end;
procedure PWords(A: Word; B: Word; C: Byte);
begin A := B; end;
end.
