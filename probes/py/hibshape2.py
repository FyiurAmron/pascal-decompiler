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
    print(f"== {ver} ip={mz.ip:#x}:")
    for i in disassemble(mz.image, 0, set()):
        if "1234" in i.text or i.text in ("xor ah, ah",) or (i.mnemonic == "mov" and ("al" in i.text or "ax" in i.text) and "[" in i.text):
            print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}")
