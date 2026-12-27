program Q09;
{$N+}
begin
  asm
    nop
    fadd qword ptr [bx + si]
    nop
  end;
end.
