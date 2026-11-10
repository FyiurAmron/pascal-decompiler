{ 13ED P3082 bulk save/load over aliased bytes: the two
  `until L257 = 30` loops move Integers between L514 and
  [L257*2+3732h], but 3734h..376Dh overlays G31EA's
  record tail (element 40 F0002 chars) and live scalars
  (B373A..B3745, G3740), so no flat table can carve
  there. Game bytes per side:

  write:
    lea di,[bp-202h]; push ss; push di
    mov al,[bp-101h]; xor ah,ah
    db $8B,$F8 (mov di,ax)
    shl di,1
    mov ax,[di+3732h]
    cwd
    push dx; push ax
    xor ax,ax; push ax
    call far ptr text_write_long
    call far ptr text_writeln
    call far ptr io_check
  read:
    lea di,[bp-202h]; push ss; push di
    call far ptr text_read_int
    db $8B,$D0 (mov dx,ax)
    mov al,[bp-101h]; xor ah,ah
    db $8B,$F8 (mov di,ax)
    shl di,1
    mov [di+3732h],dx
    call far ptr text_readln
    call far ptr io_check

  [bp-202h] is the frame Text file, [bp-101h] the byte
  counter 1..30. The write side is proven codegen
  (strdstable T2 pins $8B $F8, tablewrite T4 the
  shl/cwd/dx:ax/width-0 shape). The read park ($8B $D0)
  and the overlay spelling are the open questions this
  vision probes: an absolute-address array access
  compiles through ES (N1 pins the override, so the
  address form cannot spell the game's flat access),
  and absolute over an absolute-addressed anchor
  resolves to the address too (A3 pins the same ES
  shape). Only a sequential anchor keeps the
  symbol-anchored array flat (A4 pins the 4-byte near
  forms); the anchor displaces the record tail, so the
  carve truncates G31EA to [1..39] and the emitter
  spells the tail as filler plus the anchor.

  Allowed deviations: anchor size (any cover of the
  array head), array bounds ([1..30] over the game's
  1..30 counter; [0..29] folds one word lower).
  Resolved 2026-11-10: R1/A4/A2/H1 green under 7.01
  and 7.0 with N1/A3 negative; the overlay pass
  carves (31, 2, integer) at 0x3732, G31EA renders
  [1..39], and both loops read `G3732[L257]` through
  `array[0..30] of Integer absolute F3732`. }

unit V;

interface

var
  Anchor: array[0..5] of Byte absolute $0:$3734;
  W: array[1..30] of Integer absolute Anchor;

procedure PW(I: Byte);
procedure PR(I: Byte);

implementation

procedure PW(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Rewrite(F);
  WriteLn(F, W[I]);
  Close(F);
end;

procedure PR(I: Byte);
var F: Text;
begin
  Assign(F, 'x');
  Reset(F);
  ReadLn(F, W[I]);
  Close(F);
end;

end.
