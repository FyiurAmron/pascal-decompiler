import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from probes import HIBYTE_SRC
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, {"HIBYTE": HIBYTE_SRC}, timeout=600)
    exe = out.get("HIBYTE.EXE")
    mz = parse_mz(exe)
    print(f"== {ver}:")
    for i in disassemble(mz.image, 0, set()):
        if i.addr < mz.ip and i.mnemonic in ("mov",) and ("0x5" in i.text or "0x34" in i.text or "0x12" in i.text):
            print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}")
