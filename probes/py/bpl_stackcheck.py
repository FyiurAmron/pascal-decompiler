import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
print("compiler:", dosbox.compiler_dir("7.0"))
src = {"SCK": ("program SCK;\nprocedure P;\nvar x: Integer;\nbegin\n  x := 1;\nend;\n"
               "begin\n  P;\nend.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out.get("SCK.EXE")
if exe is None:
    print("FAILED:", out.get("SCK.LOG", b"")[:300])
else:
    mz = parse_mz(exe)
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    for i, ins in enumerate(code[:-1]):
        if ins.text == "xor ax, ax" and code[i+1].mnemonic == "lcall" and code[i+1].far_call:
            print("xor/lcall:", [f"{s:04X}:{o:04X}" for s, o in [code[i+1].far_call]])
