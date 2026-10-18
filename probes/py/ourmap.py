import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = {"HELPERS": (
    "program HELPERS;\n"
    "var t: Text; s: string; i: Integer;\n"
    "procedure P;\n"
    "begin\n"
    "  if s = 'B' then i := 1;\n"
    "  i := Random(10);\n"
    "end;\n"
    "begin\n"
    "  Assign(t, '');\n"
    "  Rewrite(t);\n"
    "  writeln(t, 'A', 42);\n"
    "  P;\n"
    "  Close(t);\n"
    "end.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
mz = parse_mz(out["HELPERS.EXE"])
insns = disassemble(mz.image, 0, set(mz.reloc_linear()))
calls = Counter()
for i in insns:
    if i.far_call is not None:
        calls[i.far_call] += 1
for (s, o), n in sorted(calls.items()):
    print(f"  {s:04X}:{o:04X} x{n}")
