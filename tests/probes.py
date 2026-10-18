"""Behavioral fingerprint probes for the bundled TP 7.0 toolchain.

Recompile these sources against any TP 7 build and compare the
emitted System helper offsets: identical helpers mean an
identical RTL. Recorded 2026-10-03 (see docs/analysis-log.md):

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

# Frame layout matrix for frame_of(): one procedure per
# parameter/local shape, each body touching every declared slot so nothing
# is optimized away. Expected frames are asserted in test_dosbox.py.
FRAME_SRC = """program FRAME;
var GW: Word;
procedure NOARG;
begin GW := 1; end;
procedure PWORD1(x: Word);
begin GW := x; end;
procedure PWORD2(x, y: Word);
begin GW := x + y; end;
procedure PMIX1(b: Byte; w: Word);
begin GW := b + w; end;
procedure PMIX2(w: Word; b: Byte);
begin GW := w + b; end;
procedure PBYTE3(x, y, z: Byte);
begin GW := x + y + z; end;
procedure PSTR2(s1, s2: string);
begin GW := length(s1) + length(s2); end;
procedure PVAR(var x: Word);
begin x := 1; end;
procedure LWORD2;
var a, b: Word;
begin a := 1; b := 2; GW := a + b; end;
procedure LSTR1;
var s: string;
begin s := 'x'; GW := length(s); end;
procedure LBYTE3;
var b1, b2, b3: Byte;
begin b1 := 1; b2 := 2; b3 := 3; GW := b1 + b2 + b3; end;
procedure LMIX(b: Byte; w: Word);
var v: Byte;
begin v := b; GW := v + w; end;
begin
 NOARG; PWORD1(1); PWORD2(1, 2); PMIX1(1, 2); PMIX2(2, 1);
 PBYTE3(1, 2, 3); PSTR2('a', 'b'); PVAR(GW); LWORD2; LSTR1;
 LBYTE3; LMIX(1, 2);
end.
"""

# Parameter/frame/call corpus for ret-N recovery: one procedure per
# parameter/result/frame shape, each body touching every declared slot,
# every routine called from the main block. Expected TPC 7.01 bytes
# are asserted in test_dosbox.py (prologue/epilogue/call shapes).
PARAM_SRC = """program PARAM;
type S20 = string[20];
var GW: Word; GL: LongInt; GR: Real; GS: string; GB: Byte;
procedure VB(b: Byte);
begin GB := b; end;
procedure VI(i: Integer);
begin GW := i; end;
procedure VW(w: Word);
begin GW := w; end;
procedure VL(x: LongInt);
begin GL := x; end;
procedure VR(r: Real);
begin GR := r; end;
procedure VB2(b: Boolean);
begin if b then GW := 1; end;
procedure VC(c: Char);
begin if c = 'a' then GW := 2; end;
procedure WV(var w: Word);
begin w := 3; end;
procedure WL(var l: LongInt);
begin l := 4; end;
procedure WS(var s: string);
begin s := 's'; end;
procedure VS(s: string);
begin GS := s; end;
procedure VS20(s: S20);
begin GS := s; end;
procedure PM(a, b: Integer; var c: LongInt; s: string);
begin GW := a + b; c := GW; WriteLn(s); end;
function FB: Byte;
begin FB := 5; end;
function FW: Word;
begin FW := 6; end;
function FL: LongInt;
begin FL := 7; end;
function FR: Real;
begin FR := 8.5; end;
function FS: string;
begin FS := 'fs'; end;
function FS2(x: Word): string;
begin if x = 0 then FS2 := 'z'; end;
function FP: Pointer;
begin FP := nil; end;
procedure FFar(a: Word; var l: LongInt); far;
begin l := a; end;
function FFarF(x: Integer): LongInt; far;
begin FFarF := x; end;
procedure LP(a: Word; b: Byte);
var v: Word; t: Byte;
begin v := a; t := b; GW := v + t; end;
procedure Outer(a: Word);
  procedure Inner(b: Word);
  begin GW := a + b; end;
begin Inner(a); end;
procedure PC(const c: Word);
begin GW := c; end;
procedure PU(var u);
begin GW := Word(u); end;
begin
 VB(1); VI(-2); VW(3); VL(100000); VR(1.5); VB2(True); VC('z');
 WV(GW); WL(GL); WS(GS); VS('vs'); VS20('vs20');
 PM(1, 2, GL, 'hi'); GB := FB; if FP = nil then GW := 10; GW := FW; GS := FS2(7); GL := FL; GR := FR; GS := FS;
 FFar(4, GL); GL := FFarF(5); LP(6, 7); Outer(8); PC(9);
 PU(GW);
end.
"""
