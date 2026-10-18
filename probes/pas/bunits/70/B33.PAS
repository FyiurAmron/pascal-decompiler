unit B33;
interface
function Test33: Boolean;
procedure Child33;
implementation
uses Dos;
{$Q+}
var
  Save33: Pointer;
procedure Silent33; far;
begin
  ExitProc := Save33;
  if ErrorAddr <> nil then
    Halt(ExitCode);
end;
procedure Child33;
var
  A, B, C: Byte;
begin
  Save33 := ExitProc;
  ExitProc := @Silent33;
  A := 200;
  B := 200;
  C := A * B;
  ExitProc := Save33;
  Halt(0);
end;
function Test33: Boolean;
var
  Code: Word;
  Err: Word;
begin
  SwapVectors;
  Exec(ParamStr(0), '/T33');
  SwapVectors;
  Err := DosError;
  Code := DosExitCode;
  if Err <> 0 then
    Test33 := False
  else if Code = 215 then
    Test33 := True
  else
    Test33 := False;
end;
end.
