program F1;
procedure Callee(B: Boolean; S1: string; S2: string); far;
begin
end;
procedure Caller; far;
var L: string;
begin
  L := 'y';
  Callee(True, 'x', L);
end;
begin
  Caller;
end.
