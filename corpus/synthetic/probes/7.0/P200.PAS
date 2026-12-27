program RW;
var G: LongInt; I: Integer; W: Word; J: Integer;
begin
  WriteLn('a', Trunc(G / 180.0), 'b', I, 'c');
  WriteLn('a', Trunc(I * 0.1));
  WriteLn('a', Trunc(I / 2.0));
  WriteLn('a', Trunc(I / 1.5), 'b', W);
  WriteLn('a', Trunc(I / (J * 0.5)));
end.
