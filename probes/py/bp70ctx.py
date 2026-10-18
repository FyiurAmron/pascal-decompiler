import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {
 "GSHF": ("program GSHF;\nvar L, R: LongInt;\nbegin\n  L := $12345678;\n"
          "  R := L shl 17;\n  R := L shr 17;\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
art, split, sys_seg, _, relocs = analyse(out["GSHF.EXE"])
for i in _verified_code(split, relocs):
    mark = "  <--" if i.far_call is not None and i.far_call[0] == sys_seg else ""
    print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}{mark}")
