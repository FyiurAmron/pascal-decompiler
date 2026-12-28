program Nested;
{ Nested procedures that use the locals of both outer scopes. }
var G: Integer;

procedure Outer(A: Integer);
var X: Integer;

  procedure Middle(B: Integer);
  var Y: Integer;

    procedure Inner;
    begin
      X := X + Y;
      Y := A;
    end;

  begin
    Y := B;
    Inner;
    X := X + Y;
  end;

begin
  X := 1;
  Middle(A + 1);
  G := X;
end;

procedure Run;
begin
  Outer(5);
  WriteLn(G);
end;

begin
  Run;
end.
