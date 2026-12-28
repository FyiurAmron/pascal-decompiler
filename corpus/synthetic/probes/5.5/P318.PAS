program Objects;
{ Objects with a constructor, inheritance and virtual methods. }
type
  Shape = object
    Size: Integer;
    constructor Init(N: Integer);
    procedure Grow(N: Integer);
    function Area: Integer; virtual;
  end;
  Square = object(Shape)
    function Area: Integer; virtual;
  end;
  ShapePtr = ^Shape;
var A: Shape; B: Square; P: ShapePtr;

constructor Shape.Init(N: Integer);
begin
  Size := N;
end;

procedure Shape.Grow(N: Integer);
begin
  Size := Size + N;
end;

function Shape.Area: Integer;
begin
  Area := Size;
end;

function Square.Area: Integer;
begin
  Area := Size * Size;
end;

procedure Run;
begin
  A.Init(3);
  B.Init(4);
  B.Grow(1);
  P := @B;
  WriteLn(A.Area, ' ', P^.Area);
end;

begin
  Run;
end.
