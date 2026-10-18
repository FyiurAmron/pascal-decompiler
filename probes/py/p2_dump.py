import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
sys.path.insert(0, "build/tmp")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from p2_src import P2A, P2B
out = dosbox.compile_all("7.0", {"P2APRB": P2A, "P2BPRB": P2B})
for name in ("P2APRB", "P2BPRB"):
    exe = out.get(name + ".EXE")
    if exe is None:
        print(name, "FAILED:", out.get(name + ".LOG", b"")[:300])
        continue
    mz = parse_mz(exe)
    print(f"=== {name} pre-entry [0, {mz.ip:#x}):")
    for ins in disassemble(mz.image, 0, set()):
        if ins.addr < mz.ip:
            print(f"  {ins.addr:04x} {ins.text}")
