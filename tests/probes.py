"""Behavioral fingerprint probes for the bundled TP 7.0 toolchain.

Recompile these sources against any TP 7 build and compare the
emitted System helper offsets: identical helpers mean an
identical RTL. Recorded 2026-10-03 (see analysis-log.md):

- 7.0 (tools/tp70): shl-value 07C1, shr-value 07A8,
  shl-assign 0595, shr-assign 057C; range 029F (di 0/7/8),
  overflow 02C7.
- 7.01 (tools/tp701): shl-value 07CB, shr-value 07A8,
  shl-assign 059F, shr-assign 057C; range/overflow identical.

SHLMAT: every LongInt shift goes through a helper call -
value-context and assignment-context use different pairs
(see above); no count is ever inlined.

RNGCHK (`{$R+}{$Q+}`): narrowing stores call the range
helper 029F with the target type in di (0 = Byte, 7 = Word,
8 = ShortInt); overflowing arithmetic calls 02C7 when the
jump-no-overflow falls through.

HIBYTE: `R := Word(Hi(W))` reads the high byte zero-extended
(`mov al,[Hi]; xor ah,ah`) on 7.01; 7.0 word-reads the high
byte plus its neighbour (`mov ax,[Hi]`).

DECDD: BASM `DD 666777` stores the full dword on 7.01 but
only the low word on 7.0 (high word zero).
"""
SHLMAT_SRC = """program SHLMAT;
var x: LongInt; c: Byte;
begin
  x := 1;
  Writeln(x shl 0);
  Writeln(x shr 0);
  Writeln(x shl 1);
  Writeln(x shr 1);
  Writeln(x shl 7);
  Writeln(x shr 7);
  Writeln(x shl 8);
  Writeln(x shr 8);
  Writeln(x shl 15);
  Writeln(x shr 15);
  Writeln(x shl 16);
  Writeln(x shr 16);
  Writeln(x shl 17);
  Writeln(x shr 17);
  Writeln(x shl 23);
  Writeln(x shr 23);
  Writeln(x shl 24);
  Writeln(x shr 24);
  Writeln(x shl 31);
  Writeln(x shr 31);
  c := 17;
  Writeln(x shl c);
  Writeln(x shr c);
end.
"""

RNGCHK_SRC = """program RNGCHK;
{$R+}{$Q+}
var B: Byte; S: ShortInt; I: Integer; W: Word;
begin
  I := 127; B := I;
  I := 128; B := I;
  I := 255; B := I;
  I := -1; B := I;
  I := 127; S := I;
  I := 128; S := I;
  I := -128; S := I;
  I := -129; S := I;
  B := B + 1;
  S := S - 1;
  W := 65535; I := W;
end.
"""

HIBYTE_SRC = """program HIBYTE;
var W, R: Word;
begin
  W := $1234;
  R := Word(Hi(W));
end.
"""

DECDD_SRC = """program DECDD;
function GetDD46: Longint; assembler;
asm
  JMP @Skip
@Val:
  DD 666777
@Skip:
  MOV AX, WORD PTR @Val
  MOV DX, WORD PTR @Val+2
end;
var L: LongInt;
begin
  L := GetDD46;
end.
"""

ASNSHF_SRC = """program ASNSHF;
var L, R: LongInt;
begin
  L := $12345678;
  R := L shl 17;
  R := L shr 17;
end.
"""
