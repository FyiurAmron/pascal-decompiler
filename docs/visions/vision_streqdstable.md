{ PREFIX_07 0x130D: near proc, three string value params
  (256-byte frame copies) and three var word params. A byte
  counter runs 1..23; each pass compares the first two
  strings against an indexed ds:0-based string[1] table
  (ds:2..46 hold the 23-letter alphabet a..z without q/v/x)
  and stores the index into the matching var param; the
  tail is Val(s3, w3, code). Game bytes per site:

    lea di,[bp-100h]; push ss; push di
    mov al,[bp-301h]; xor ah,ah
    mov di,ax              ; 8B F8
    shl di,1
    add di,0               ; 81 C7 0000, no reloc
    push ds; push di
    call far ptr str_eq
    jne past
    mov al,[bp-301h]; xor ah,ah
    les di,[bp+0Ch]; mov es:[di],ax    ; site 2: [bp+8]

  Allowed deviations: table bounds ([0..23] at ds:0 or
  [1..23] at ds:2 behind a zero word), const/var storage,
  index width, loop spelling (for-to or repeat/until).
  Resolved 2026-11-10: T2 pins [1..23] at ds:2, DI-shift
  arm, const pool ahead of the string literals; the pool
  is TPDLOW's K0000 head, spelled through the K view. }

program T1;

const
  TABLE: array[0..23] of string[1] = (
    '', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
    'k', 'l', 'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w',
    'y', 'z');

procedure P(A0, A1, A2: string; var A3, A4, A5: Word);
var
  I: Byte;
  Code: Word;
begin
  for I := 1 to 23 do
  begin
    if A0 = TABLE[I] then
      A3 := I;
    if A1 = TABLE[I] then
      A4 := I;
  end;
  Val(A2, A5, Code);
end;

var
  S0, S1, S2: string;
  W0, W1, W2: Word;

begin
  S0 := 'a';
  S1 := 'b';
  S2 := '12';
  P(S0, S1, S2, W0, W1, W2);
end.
