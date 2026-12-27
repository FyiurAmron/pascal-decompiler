program RCHK;
var R: Real; I: Integer; B: Byte; W: Word;
begin
  {$R+} I := Trunc(R); {$R-}
  {$R+} I := Round(R * 2); {$R-}
  {$R+} B := Trunc(R); {$R-}
  {$R+} W := Round(R); {$R-}
end.
