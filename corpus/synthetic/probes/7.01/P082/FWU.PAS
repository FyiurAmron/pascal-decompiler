unit FWU;
interface
procedure Caller;
implementation
procedure CalleeFP(A0: Integer; A1: Word); forward;
function CalleeFF(A0: Integer; A1: Word): Integer; forward;
procedure Caller;
begin
  CalleeFP(1, 2);
  if CalleeFF(5, 6) = 0 then;
end;
procedure CalleeFP;
begin
end;
function CalleeFF;
begin
  CalleeFF := 1;
end;
begin
end.
