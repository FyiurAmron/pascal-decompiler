program NJ6;
label L1, L2;
var W: Word; I: Integer;
begin
  if W = 0 then begin
    asm
      jmp near ptr L1
    end;
  end;
  W := 1;
  L1: W := 2;
  for I := 1 to 200 do W := W + I;
  L2: W := 3;
  asm
    jmp near ptr L2
  end;
  W := 4;
end.
