program Drawing;
{ Graph calls. Stops when no driver is found. }
uses Graph;
var Driver, Mode, I: Integer;
procedure Run;
begin
  Driver := Detect;
  InitGraph(Driver, Mode, '');
  if GraphResult <> grOk then Halt(1);
  SetColor(Yellow);
  for I := 1 to 5 do Circle(100, 100, I * 10);
  SetFillStyle(SolidFill, Red);
  Bar(10, 10, 50, 40);
  Line(0, 0, GetMaxX, GetMaxY);
  OutTextXY(20, 60, 'text');
  CloseGraph;
end;

begin
  Run;
end.
