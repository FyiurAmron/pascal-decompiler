import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
sys.path.insert(0, "build/tmp")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from p2_src2 import P2C
INT = P2C.replace("G019E: Word;", "G019E: Integer;")
out = dosbox.compile_all("7.0", {"P2IPRB": INT})
exe = out.get("P2IPRB.EXE")
if exe is None:
    print("FAILED:", out.get("P2IPRB.LOG", b"")[:500])
else:
    mz = parse_mz(exe)
    insns = disassemble(mz.image, 0, set())
    started = False
    for ins in insns:
        if ins.text == "push bp":
            started = True
        if started and ins.addr < mz.ip:
            print(f"  {ins.addr:04x} {ins.text} {ins.raw.hex()}")
