program Conditions;
{ if and else over Integer, Word, Byte, LongInt and Char comparisons. }
var I, J: Integer; W: Word; B: Byte; L: LongInt; C: Char; R: Integer;
begin
  I := 3; J := 4; W := 40000; B := 7; L := 100000; C := 'k'; R := 0;
  if I < J then R := R + 1;
  if I = 0 then R := 100 else R := R + 2;
  if W > 5 then R := R + 4 else if W = 1 then R := 200;
  if B <> 7 then R := 300 else begin
    R := R + 8;
    J := 5;
  end;
  if L >= 65536 then R := R + 16;
  if (C >= 'a') and (C <= 'z') then R := R + 32;
  if J <= I then R := 400;
  WriteLn(R);
end.
