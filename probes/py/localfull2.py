import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {"L4": ("program L4;\nvar W: Word;\nprocedure P;\nvar LB: ShortInt; LW2, LW: Word;\n"
               "begin\n  LW := ($2DF - LW2) + LB;\n  W := LW;\nend;\nbegin\n  P;\nend.\n")}
out = dosbox.compile_all("7.0", srcs, timeout=600)
art, split, _, _, relocs = analyse(out["L4.EXE"])
for i in _verified_code(split, relocs):
    print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
