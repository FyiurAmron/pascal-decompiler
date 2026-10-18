{$N+}
unit B22;
interface
function Test22: Boolean;
implementation
function Test22: Boolean;
var
  SW1, SW2: Word;
  S: String;
begin
  asm
    FINIT
  end;
  asm
    FLD1
  end;
  asm
    FLDZ
  end;
  asm
    FDIV ST(1), ST
  end;
  asm
    FSTSW SW1
  end;
  Str(1.5:10:5, S);
  asm
    FSTSW SW2
  end;
  asm
    FINIT
  end;
  if SW1 = SW2 then
    Test22 := True
  else
    Test22 := False;
end;
end.
