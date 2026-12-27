unit B; interface uses A; const BC: array[1..2] of Byte = (193, 194); procedure BP;
implementation
procedure BP; begin AP; if BC[1] = 0 then Halt end;
end.
