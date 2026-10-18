import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {"L1": ("program L1;\nvar W: Word;\nprocedure P;\nvar LB: Byte; LW2, LW: Word;\n"
               "begin\n  LW := LB + ($2DF - LW2);\n  W := LW;\nend;\nbegin\n  P;\nend.\n")}
out = dosbox.compile_all("7.0", srcs, timeout=600)
art, split, _, _, relocs = analyse(out["L1.EXE"])
for i in _verified_code(split, relocs):
    print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
