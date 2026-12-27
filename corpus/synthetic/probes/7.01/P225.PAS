program SLG;
{$G+}{$S-}
var done: Boolean;
procedure Outer;
var buf: array[0..9] of Byte;
  procedure Middle;
  var m: Byte;
    procedure Inner(p: Pointer; flag: Byte);
    begin
      if flag = m then done := p <> nil;
    end;
  begin
    Inner(@buf, 1);
  end;
begin
  Middle;
end;
begin
  Outer;
end.
