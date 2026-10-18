import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {"BB": ("program BB;\nvar T: Text; B: Byte; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  writeln(T, 'A fairly long literal string here', $2DF - W2 + B, 'tail');\n  Close(T);\nend.\n")}
out = dosbox.compile_all("7.0", srcs, timeout=600)
art, split, _, _, relocs = analyse(out["BB.EXE"])
code = _verified_code(split, relocs)
started = False
for i in code:
    if i.text.startswith("mov al,"):
        started = True
    if started:
        print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
        if i.mnemonic == "lcall" and started and i.addr > 0x60:
            break
