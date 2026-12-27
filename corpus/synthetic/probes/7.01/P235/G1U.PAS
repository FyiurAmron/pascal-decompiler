unit G1U;

interface

procedure P(B0: Boolean; B1: string; var B2: string);

implementation

procedure P(B0: Boolean; B1: string; var B2: string);
begin
  B2 := B1;
end;

end.
