import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
sys.path.insert(0, "build/tmp")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from p2_src2 import P2C
out = dosbox.compile_all("7.0", {"P2CPRB": P2C})
exe = out.get("P2CPRB.EXE")
if exe is None:
    print("FAILED:", out.get("P2CPRB.LOG", b"")[:500])
else:
    mz = parse_mz(exe)
    print(f"=== P2C pre-entry [0, {mz.ip:#x}):")
    for ins in disassemble(mz.image, 0, set()):
        if ins.addr < mz.ip:
            print(f"  {ins.addr:04x} {ins.text}")
