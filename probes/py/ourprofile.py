import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = {"HELLO": "program HELLO;\nbegin\n  WriteLn('Hi');\nend.\n"}
out = dosbox.compile_all("7.0", src, timeout=300)
mz = parse_mz(out["HELLO.EXE"])
insns = disassemble(mz.image, 0, set(mz.reloc_linear()))
calls = Counter()
for i in insns:
    if i.far_call is not None:
        calls[i.far_call] += 1
for (s, o), n in calls.most_common(12):
    print(f"  {s:04X}:{o:04X} x{n}")
