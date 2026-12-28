unit Shapes;
{ Far procedures, a private near procedure, a variable and initialization. }
interface

var Count: Integer;

procedure Add(N: Integer);
function Twice(N: Integer): Integer;

implementation

var Calls: Integer;

procedure Note;
begin
  Calls := Calls + 1;
end;

procedure Add(N: Integer);
begin
  Note;
  Count := Count + N;
end;

function Twice(N: Integer): Integer;
begin
  Note;
  Twice := N + N;
end;

begin
  Count := 10;
  Calls := 0;
end.
