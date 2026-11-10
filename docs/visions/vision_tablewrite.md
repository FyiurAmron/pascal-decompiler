{ 13ED WriteLn of an Integer table element (lines 1590/1600):
  `WriteLn(F, W[I])` with a frame Text file, a stride-2
  Integer array and a byte counter. Game bytes:

    lea di,[bp-202h]; push ss; push di
    mov al,byte ptr [bp-101h]; xor ah,ah
    db $8B,$F8 (mov di,ax)
    shl di,1
    mov ax,word ptr [di+3732h]
    cwd
    push dx; push ax
    xor ax,ax; push ax
    call far ptr text_write_long
    call far ptr text_writeln
    call far ptr io_check

  [bp-202h] is the frame Text file, [bp-101h] the byte
  counter; the shl index loads a word the cwd widens to
  the written LongInt. The $8B is proven codegen in shl
  idioms (tableidx W3); the signed widening is the open
  question this vision probes (T4 pins cwd for Integer,
  T1/T2/T3 pin xor dx,dx for Word).
  Resolved 2026-11-10: the write row consumes the T4
  shape over the file-IO overlay (see
  vision_absoverlay.md); both P3082 loops render. }

unit V;

interface

var
  F: Text;
  W: array[1..40] of Integer;

procedure P(I: Byte);

implementation

procedure P(I: Byte);
begin
  WriteLn(F, W[I]);
end;

end.
