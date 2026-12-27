unit FRMU;
interface
type TCap20 = string[20];
     TArr10 = array[0..9] of Byte;
     TArr9 = array[0..8] of Byte;
procedure POpen(S: string);
procedure PCap(S: TCap20);
procedure PVar(var S: string; X: Word);
procedure PMix(X: Word; S: string; Y: Byte);
procedure PArr(X: Word; B: TArr10);
procedure PBoth(S: string; B: TArr10);
procedure POdd(B: TArr9);
procedure PWords(A: Word; B: Word; C: Byte);
implementation
procedure POpen(S: string);
begin S := S; end;
procedure PCap(S: TCap20);
begin S := S; end;
procedure PVar(var S: string; X: Word);
begin X := X; S := S; end;
procedure PMix(X: Word; S: string; Y: Byte);
begin X := X; Y := Y; end;
procedure PArr(X: Word; B: TArr10);
begin X := X; B[0] := 0; end;
procedure PBoth(S: string; B: TArr10);
begin B[0] := 0; end;
procedure POdd(B: TArr9);
begin B[0] := 0; end;
procedure PWords(A: Word; B: Word; C: Byte);
begin A := B; end;
end.
