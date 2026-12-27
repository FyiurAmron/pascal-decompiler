program SVGON;
{$G+}{$S-}

procedure Convert;
var N, Code: Integer;
    Wide: string;
    Small: string[20];
begin
  N := 42;
  Str(N, Wide);
  Str(N, Small);
  Wide := 'd;' + Wide;
  Val(ParamStr(1), N, Code);
  WriteLn(Wide, Small, N, Code)
end;
begin
  Convert
end.
