import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
from tpdecomp.disasm import disassemble
srcs = {"E1": "program E1;\nvar B: ShortInt; IB: Integer; W1, W2, W: Word; L: LongInt;\nbegin\n  W := B + ($2DF - W2);\n  W1 := W;\nend.\n"}
out = dosbox.compile_all("7.0", srcs, timeout=600)
exe = out["E1.EXE"]
mz = parse_mz(exe)
art, split, _, _, relocs = analyse(exe)
print("pre_len:", len(split.pre_entry), "body:", len(split.body), "matched:", split.matched)
code = _verified_code(split, relocs)
print("verified:", len(code))
for i in code[:25]:
    print(f"  {i.addr:04x} {i.raw.hex():10s} {i.text}")
