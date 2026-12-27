unit PT2;
interface
procedure P(var B: Byte; var W: Word);
implementation
procedure P(var B: Byte; var W: Word);
begin
  B := 0;
  W := 0;
  B := 1;
  W := 2;
end;
end.
