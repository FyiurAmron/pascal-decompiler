{$N+}
unit B05;
interface
function Test05: Boolean;
implementation
const
  CS05: Single = 1.0E-45;
  CD05: Double = 5.0E-324;
function Test05: Boolean;
var
  F: Single;
  D: Double;
begin
  F := CS05;
  D := CD05;
  if (F = 0) or (D = 0) then
    Test05 := False
  else
    Test05 := True;
end;
end.
