unit FLD;
interface
procedure P1; far;
procedure P2; far;
implementation
var T: Text; L1, L2: Integer;
procedure P1;
begin
  WriteLn('TRENUJESZ SILE I MASZ ', L1, ' SILY I ZOSTALO CI ', L2, ' RAZY');
end;
procedure P2;
begin
  WriteLn('TRENUJESZ SILE I MASZ ', L1,
    ' SILY I ZOSTALO CI ', L2, ' RAZY');
end;
end.
