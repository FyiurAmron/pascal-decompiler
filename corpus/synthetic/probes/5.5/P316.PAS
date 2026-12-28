program Screen;
{ Crt calls. }
uses Crt;
var I: Integer;
procedure Run;
begin
  TextColor(Yellow);
  TextBackground(Blue);
  ClrScr;
  for I := 1 to 3 do begin
    GotoXY(I * 2, I);
    Write('line ', I);
  end;
  I := WhereX + WhereY;
  if KeyPressed then I := 0;
  Delay(10);
  NoSound;
  TextAttr := 7;
  WriteLn(I);
end;

begin
  Run;
end.
