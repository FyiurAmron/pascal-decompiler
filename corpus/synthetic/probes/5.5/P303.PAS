program CaseRanges;
{ case over Integer and Char with lists, ranges and else. }
var I, R: Integer; C: Char;

function Kind(N: Integer): Integer;
begin
  case N of
    1: Kind := 10;
    2, 4: Kind := 20;
    5..9: Kind := 30;
  else
    Kind := 40;
  end;
end;

procedure Run;
begin
  R := 0;
  for I := 1 to 10 do R := R + Kind(I);
  C := 'x';
  case C of
    'a'..'m': R := R + 1;
    'n'..'z', '_': R := R + 2;
    '0': R := R + 3;
  end;
  WriteLn(R);
end;

begin
  Run;
end.
