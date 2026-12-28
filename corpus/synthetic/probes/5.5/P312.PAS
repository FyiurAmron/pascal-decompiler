program Files;
{ Text, typed and untyped files with IOResult. Reads a missing file. }
var T: Text; F: file of Integer; U: file; S: string; I: Integer; N: Word;
procedure Run;
begin
  Assign(T, 'P312.$$$');
  {$I-}
  Reset(T);
  I := IOResult;
  if I = 0 then begin
    while not Eof(T) do ReadLn(T, S);
    Close(T);
  end;
  Assign(F, 'P312.$$$');
  Reset(F);
  if IOResult = 0 then begin
    Read(F, I);
    Seek(F, FilePos(F) + 1);
    Close(F);
  end;
  Assign(U, 'P312.$$$');
  Reset(U, 1);
  if IOResult = 0 then begin
    BlockRead(U, S, 10, N);
    Close(U);
  end;
  {$I+}
  WriteLn('status ', I);
end;

begin
  Run;
end.
