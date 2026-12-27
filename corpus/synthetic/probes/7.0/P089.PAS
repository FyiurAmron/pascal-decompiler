program L1; type S8 = string[8]; function F(S: S8): LongInt; begin F := Length(S) end;
begin WriteLn(F('ab')) end.
