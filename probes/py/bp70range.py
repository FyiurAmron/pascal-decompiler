import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
from collections import Counter
import dosbox
from tpdecomp.reconstruct import analyse, _verified_code
print("compiler:", dosbox.compiler_dir("7.0"))
srcs = {"BRNG": ("program BRNG;\n{$R+}{$Q+}\nvar B: Byte; S: ShortInt; I: Integer; W: Word;\nbegin\n"
                 "  I := 128; B := I;\n  I := 128; S := I;\n  B := B + 1;\n  S := S - 1;\n  W := 65535; I := W;\nend.\n")}
out = dosbox.compile_all("7.0", srcs, timeout=600)
exe = out.get("BRNG.EXE")
if exe is None:
    print("FAILED"); sys.exit()
from tpdecomp.mz import parse_mz
mz = parse_mz(exe)
art, split, sys_seg, _, relocs = analyse(exe)
code = _verified_code(split, relocs)
tags = Counter()
ov = 0
for n, i in enumerate(code[:-1]):
    j = code[n+1]
    if j.mnemonic == "lcall" and j.far_call is not None and j.far_call[0] == sys_seg:
        if j.far_call[1] not in (0x691, 0x5DD, 0x291) and i.text.startswith("mov di, "):
            tags[(j.far_call[1], int(i.text.split(", ")[1], 16))] += 1
        if j.text.startswith("jno"):
            pass
    if i.text.startswith("jno") and code[n+1].mnemonic == "lcall" and code[n+1].far_call is not None and code[n+1].far_call[0] == sys_seg:
        print(f"  jno -> {code[n+1].far_call[1]:04X}")
        ov += 1
print("range-check (off, di):", dict(sorted(tags.items())))
print("overflow pairs:", ov)
