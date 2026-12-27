unit A; interface const AC: array[1..2] of Byte = (177, 178); procedure AP;
implementation
procedure AP; begin if AC[1] = 0 then Halt end;
end.
