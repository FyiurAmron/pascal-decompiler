{ tpdecomp: reconstructed from UNIT5.TPU (Turbo Pascal 7.0 unit) }
{ 2 code block(s) / 68 bytes, 0 bytes typed constants, 6 relocation record(s) }
unit Unit5;
interface
procedure F;
procedure G;
implementation

{ entry 1, 1 argument(s) NOT recovered }
procedure F;
begin
  asm
    sub sp, 2
    mov ax, word ptr [bp + 6]
    inc ax
    mov word ptr [bp - 2], ax
    mov ax, word ptr [bp - 2]
  end;
end;

{ entry 2 }
procedure G;
begin
  asm
    mov di, 0 { segment reloc }
    push ds
    push di
    mov al, 78h
    push ax
    xor ax, ax
    push ax
    { call far System.entry@01C8h: not assemblable as-is }
    { call far System.entry@01D0h: not assemblable as-is }
    { call far System.entry@0190h: not assemblable as-is }
  end;
end;

end.
