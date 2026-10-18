import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
import importlib.util
spec = importlib.util.spec_from_file_location("o24", "probes/py/or24_probe.py")
o24 = importlib.util.module_from_spec(spec)
sys.argv = ["x"]
spec.loader.exec_module(o24)
out = dosbox.compile_all("7.01", o24.CANDS)
mz = parse_mz(out["OR24.EXE"])
lo, hi = main_segment(mz)
allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
for i in allins:
    if 0x60 <= i.addr <= 0xC9 and not i.reloc and i.mnemonic in ("cmp", "je", "jne", "jmp"):
        print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
