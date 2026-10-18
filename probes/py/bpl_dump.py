import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = {"SCK": ("program SCK;\nprocedure P;\nvar x: Integer;\nbegin\n  x := 1;\nend;\n"
               "begin\n  P;\nend.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out.get("SCK.EXE")
print("exe:", len(exe) if exe else None)
mz = parse_mz(exe)
insns = disassemble(mz.image, 0, set(mz.reloc_linear()))
calls = Counter(i.far_call for i in insns if i.far_call is not None)
for c, n in calls.most_common(10):
    print(f"  {c[0]:04X}:{c[1]:04X} x{n}")
