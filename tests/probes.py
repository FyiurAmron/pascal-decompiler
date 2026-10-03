"""Behavioral fingerprint probes for the bundled TP 7.0 toolchain.

Recompile these sources against any TP 7 build and compare the
emitted System helper offsets: identical helpers mean an
identical RTL. The offsets below are OUR toolchain's
(recorded 2026-10-03; see analysis-log.md).

SHLMAT: every LongInt shift goes through a helper call -
`x shl N` uses 07CB, `x shr N` uses 07A8, for every count
in 0, 1, 7, 8, 15, 16, 17, 23, 24, 31 plus variable counts.
Stored shifts (`R := L shl 17`) use 059F and 057C instead.
No count is ever inlined.

RNGCHK (`{$R+}{$Q+}`): narrowing stores call the range
helper 029F with the target type in di (0 = Byte, 7 = Word,
8 = ShortInt); overflowing arithmetic calls 02C7 when the
jump-no-overflow falls through.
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

ASNSHF_SRC = """program ASNSHF;
var L, R: LongInt;
begin
  L := $12345678;
  R := L shl 17;
  R := L shr 17;
end.
"""
