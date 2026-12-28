program Records;
{ Record fields, record copies and with over a variable and a pointer. }
type
  Point = record X, Y: Integer; end;
  Item = record
    Tag: Byte;
    Pos: Point;
    Total: LongInt;
  end;
  ItemPtr = ^Item;
var A, B: Item; P: ItemPtr;

procedure Fill(var R: Item; N: Integer);
begin
  with R do begin
    Tag := 1;
    Pos.X := N;
    Pos.Y := N + 1;
    Total := N;
  end;
end;

procedure Run;
begin
  Fill(A, 6);
  B := A;
  P := @B;
  with P^ do begin
    Tag := Tag + 1;
    Pos.X := Pos.X + Pos.Y;
  end;
  with B.Pos do Y := X;
  WriteLn(A.Tag, ' ', B.Tag, ' ', B.Pos.X, ' ', B.Pos.Y, ' ', B.Total);
end;

begin
  Run;
end.
