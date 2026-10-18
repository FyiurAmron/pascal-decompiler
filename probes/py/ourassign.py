import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
from probes import ASNSHF_SRC
out = dosbox.compile_all("7.0", {"ASNSHF": ASNSHF_SRC}, timeout=600)
open("build/tmp/ASNSHF.EXE", "wb").write(out["ASNSHF.EXE"])
mz = parse_mz(out["ASNSHF.EXE"])
insns = {i.addr: i for i in disassemble(mz.image, 0, set(mz.reloc_linear()))}
for seg, off in ((None, 0x59F), (None, 0x57C)):
    sites = sorted(a for a, i in insns.items() if i.far_call is not None and i.far_call[1] == off)
    print(f"calls to {off:04X} at:", [hex(s) for s in sites])
