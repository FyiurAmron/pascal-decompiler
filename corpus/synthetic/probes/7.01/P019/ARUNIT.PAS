unit ARUNIT;
interface
procedure P01;
procedure P02;
procedure P03;
procedure P04;
procedure P05;
procedure P06;
implementation
var
  W, A: Word;
  I: Integer;
  L: LongInt;
procedure P01;
begin
  W := 0;
end;
procedure P02;
begin
  W := A + 1;
end;
procedure P03;
begin
  W := A + 10;
end;
procedure P04;
begin
  L := 0;
end;
procedure P05;
begin
  L := L + 10;
end;
procedure P06;
begin
  L := L + A;
end;
end.
