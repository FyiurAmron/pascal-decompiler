"""Evaluation order of `F(Trunc) + Trunc` with a far call (game OTCHLAN .2507).

The near-call probes (T9/T11 in probes/py/pushop_probe.py) stash
the right Trunc first, but the game stashes the cross-unit
P66A7 call first. T9F pins the far-call mul form, T9D the
far-call div form: whichever flips names the rule.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/farorder_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

fu = "\r\n".join([
    "unit FU;",
    "interface",
    "function F(A: Word): Word; far;",
    "implementation",
    "function F(A: Word): Word;",
    "begin F := A + 1; end;",
    "end.",
]) + "\r\n"
puf = "\r\n".join([
    "program PUF;",
    "uses FU;",
    "var G: Word; D: Byte; W: Word;",
    "procedure T9F(M, N: Word); far;",
    "begin",
    "  D := FU.F(Trunc(M * 0.3)) + Trunc(N * 0.3);",
    "end;",
    "procedure T9D(M, N: Word); far;",
    "begin",
    "  D := FU.F(Trunc(M / 2.0)) + Trunc(N / 2.0);",
    "end;",
    "begin",
    "  T9F(G, G); T9D(G, G);",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"FU": fu, "PUF": puf}, timeout=240)
print("keys:", sorted(out.keys()))
if "PUF.EXE" not in out:
    print(out.get("PUF.LOG", b"").decode("latin1")[:500])
    raise SystemExit
mz = parse_mz(out["PUF.EXE"])
seg = bytes(mz.image[mz.cs * 16:mz.cs * 16 + mz.ip + 0x2000])
for ins in disassemble(seg, 0, set()):
    print(f"  {ins.addr:04X} {bytes(ins.raw).hex(chr(32))} {ins.text}")
