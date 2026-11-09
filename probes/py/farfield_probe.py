"""Far-field string Read/Write lowering (TP 7.01, game OTCHLAN G3048).

Pins `ReadLn(F, T[I]^.B)` / `WriteLn(F, T[I]^.B)` over
`T: array[0..100] of ^R` with a Byte frame-local index:
the shl-scaled index feeds `les di, [di + base]`, the
field offset adds explicitly, and the far pointer pushes
for the text helper.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/farfield_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

src = "\r\n".join([
    "program FARFLD;",
    "type R = record A: string[8]; B: string[28]; end;",
    "var T: array[0..100] of ^R;",
    "var F: Text;",
    "procedure P; far;",
    "var I: Byte;",
    "begin",
    "  I := 3;",
    "  ReadLn(F, T[I]^.B);",
    "  WriteLn(F, T[I]^.B);",
    "  ReadLn(F, T[I]^.A);",
    "  WriteLn(F, T[I]^.A);",
    "end;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  P;",
    "end.",
]) + "\r\n"
out = dosbox.compile_all("7.01", {"FARFLD": src}, timeout=240)
print("keys:", sorted(out.keys()))
if "FARFLD.EXE" not in out:
    print(out.get("FARFLD.LOG", b"").decode("latin1")[:500])
    raise SystemExit
mz = parse_mz(out["FARFLD.EXE"])
img = bytes(mz.image)
for ins in disassemble(img[0:0xA0], 0, set()):
    print(f"  {ins.addr:04X} {bytes(ins.raw).hex(chr(32))} {ins.text}")
