program LONGTWIN;
label JOIN, DONE;
var L: LongInt;
begin
  L := 480;
  if L >= 480 then goto JOIN;
  if L > 480 then goto JOIN;
  if L = 0 then goto JOIN;
  if L <> 0 then goto JOIN;
  if L <= -10 then goto JOIN;
  if L < 0 then goto JOIN;
  DONE: L := 1;
  JOIN: L := 2;
end.
