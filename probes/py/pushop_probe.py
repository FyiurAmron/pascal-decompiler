"""Pushed-Trunc long-combine codegen (game OTCHLAN TPD0D57:3191).

Pins `D := K - Trunc(M * C)` (and the `+` twin, and a global
destination): the Trunc result pushes as a LongInt, the
second leaf widens into dx:ax, the stash pops into bx:cx,
a long add/sub combines, and only ax stores back into the
word destination.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/pushop_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

src = "\r\n".join([
    "program PUSHOP;",
    "var G: Word; I: Integer;",
    "var A15: array[0..300] of Integer;",
    "var B15: array[0..300] of Integer;",
    "function F(A: Word): Word; far;",
    "begin F := A + 1; end;",
    "procedure T1(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := K - Trunc(M * 0.3);",
    "end;",
    "procedure T2(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := K + Trunc(M * 0.3);",
    "end;",
    "procedure T3(K, M: Word); far;",
    "begin",
    "  G := K - Trunc(M * 0.3);",
    "end;",
    "procedure T4(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := F(K) - Trunc(M * 0.3);",
    "end;",
    "procedure T5(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := F(K) - Trunc(F(M) * 0.3);",
    "end;",
    "procedure T6(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := F(K) + Trunc(M * 0.3);",
    "end;",
    "procedure T7(M: Integer; var D: Integer); far;",
    "begin",
    "  D := M - (Trunc(Random * 0.35) + 15);",
    "end;",
    "procedure T8(K, M: Word); far;",
    "var D: Word;",
    "begin",
    "  D := F(K) - (Trunc(M * 0.3) + 15);",
    "end;",
    "procedure T9(M, N: Word); far;",
    "var D: Byte;",
    "begin",
    "  D := F(Trunc(M * 0.3)) + Trunc(N * 0.3);",
    "end;",
    "procedure T10(M, N: Word); far;",
    "var D: Byte;",
    "begin",
    "  D := F(Trunc(M * 0.3)) - Trunc(N * 0.3);",
    "end;",
    "procedure T11(M, N: Word); far;",
    "var D: Word;",
    "begin",
    "  D := F(Trunc(M * 0.3)) + Trunc(N * 0.3);",
    "end;",
    "procedure T12(M, N: Word); far;",
    "var D: Byte;",
    "begin",
    "  D := Trunc(N * 0.3) - F(Trunc(M * 0.3));",
    "end;",
    "procedure T13(M, N: Word); far;",
    "var D: Byte;",
    "begin",
    "  D := Trunc(N * 0.3) + F(Trunc(M * 0.3));",
    "end;",
    "procedure T14(M, N: Word); far;",
    "var D: Word;",
    "begin",
    "  D := Trunc(N * 0.3) + F(Trunc(M * 0.3));",
    "end;",
    "procedure T15(M: Word); far;",
    "var i: Word;",
    "begin",
    "  i := M;",
    "  A15[15 * i] := A15[15 * i] + Trunc(20 * B15[15 * i] * 0.5);",
    "end;",
    "begin",
    "  T1(G, G); T2(G, G); T3(G, G); T4(G, G); T5(G, G); T6(G, G);",
    "  T7(G, I); T8(G, G); T9(G, G); T10(G, G); T11(G, G);",
    "  T12(G, G); T13(G, G); T14(G, G); T15(G);",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"PUSHOP": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "PUSHOP.EXE" not in out:
    print(out.get("PUSHOP.LOG", b"").decode("latin1")[:500])
    raise SystemExit
mz = parse_mz(out["PUSHOP.EXE"])
seg = bytes(mz.image[mz.cs * 16:mz.cs * 16 + mz.ip + 0x2000])
for ins in disassemble(seg, 0, set()):
    print(f"  {ins.addr:04X} {bytes(ins.raw).hex(chr(32))} {ins.text}")
