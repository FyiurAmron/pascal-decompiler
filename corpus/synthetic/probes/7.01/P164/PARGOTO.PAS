unit PARGOTO;
interface
procedure P(A0: Byte; S: string);
implementation
procedure P(A0: Byte; S: string);
label Near, Far;
var K: Word;
begin
  K := 1;
  if A0 <> 1 then goto Far;
  if A0 <> 2 then goto Near;
  K := 2;
Near: K := 3;
  WriteLn('pad-01'); WriteLn('pad-02'); WriteLn('pad-03');
  WriteLn('pad-04'); WriteLn('pad-05'); WriteLn('pad-06');
  WriteLn('pad-07'); WriteLn('pad-08'); WriteLn('pad-09');
  WriteLn('pad-10'); WriteLn('pad-11'); WriteLn('pad-12');
Far: K := 4;
end;
end.
