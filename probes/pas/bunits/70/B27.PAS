unit B27;
interface
function Test27: Boolean;
procedure Child27;
implementation
uses Dos;
{$R+}
var
  Save27: Pointer;
procedure Silent27; far;
begin
  ExitProc := Save27;
  if ErrorAddr <> nil then
    Halt(ExitCode);
end;
procedure Child27;
var
  B: Byte;
  Lim: Integer;
  N: Integer;
begin
  Save27 := ExitProc;
  ExitProc := @Silent27;
  Lim := 300;
  N := 0;
  for B := 0 to Lim do
    Inc(N);
  ExitProc := Save27;
  Halt(0);
end;
function Test27: Boolean;
var
  Code: Word;
  Err: Word;
begin
  SwapVectors;
  Exec(ParamStr(0), '/T27');
  SwapVectors;
  Err := DosError;
  Code := DosExitCode;
  if Err <> 0 then
    Test27 := False
  else if Code = 0 then
    Test27 := True
  else
    Test27 := False;
end;
end.
