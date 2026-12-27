unit FWG;
{$G+}
interface
procedure Caller;
implementation
procedure CalleeGP(A0: Integer; A1: Word); forward;
procedure Caller;
begin
  CalleeGP(1, 2);
end;
procedure CalleeGP;
begin
end;
begin
end.
