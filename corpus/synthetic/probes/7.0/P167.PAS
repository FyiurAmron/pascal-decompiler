program Y09;
begin
  asm
    pushf
    popf
    sahf
    clc
    cld
    cli
    cmc
    stc
    sti
    adc ax, bx
    test ax, ax
    lea ax, [bx + si]
    les di, [bx]
    aam
    ret
    loop @L0010
    nop
  @L0010:
    nop
  end;
end.
