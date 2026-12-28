program CaseSelectors;
{ case over Byte, ShortInt, Char, Boolean, an enumeration and Word. }
{ TPC 5.0 widens the Byte and ShortInt selectors to 16 bits. }
type Color = (Red, Green, Blue);
var B: Byte; S: ShortInt; C: Char; F: Boolean; E: Color; W: Word; R: Integer;
procedure Run;
begin
  B := 5; S := -2; C := 'k'; F := True; E := Blue; W := 300; R := 0;
  case B of
    1: R := 100;
    4..6: R := R + 1;
  end;
  case S of
    0: R := 200;
    -3..-1: R := R + 2;
  end;
  case C of
    'a'..'m': R := R + 4;
  end;
  case F of
    False: R := 300;
    True: R := R + 8;
  end;
  case E of
    Red, Green: R := 400;
    Blue: R := R + 16;
  end;
  case W of
    256..512: R := R + 32;
  end;
  WriteLn(R);
end;

begin
  Run;
end.
