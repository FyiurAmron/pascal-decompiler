program Results;
{ Functions of every ordinal type, LongInt, Real and string. }
type Name = string[20];
var N: Integer;

function FInt(A: Integer): Integer;
begin
  FInt := A - 1;
end;

function FWord(A: Word): Word;
begin
  FWord := A + 1;
end;

function FByte(A: Byte): Byte;
begin
  FByte := A;
end;

function FBool(A: Integer): Boolean;
begin
  FBool := A > 3;
end;

function FChar(A: Char): Char;
begin
  FChar := UpCase(A);
end;

function FLong(A: LongInt): LongInt;
begin
  FLong := A + 100000;
end;

function FReal(A: Real): Real;
begin
  FReal := A;
end;

function FStr(A: Integer): Name;
begin
  if A = 1 then FStr := 'one' else FStr := 'many';
end;

procedure Run;
begin
  N := FInt(5);
  WriteLn(N, ' ', FWord(6), ' ', FByte(7));
  if FBool(N) then WriteLn('yes');
  WriteLn(FChar('q'), ' ', FLong(5), ' ', FReal(1.5):0:2, ' ', FStr(1));
end;

begin
  Run;
end.
