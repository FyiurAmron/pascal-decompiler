import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
src = {"SCK2": ("program SCK2;\n"
                "procedure P(a: Integer);\n"
                "var x, y: Integer;\n"
                "begin\n"
                "  x := a + 1;\n"
                "  y := x * 2;\n"
                "  if y > 100 then x := y;\n"
                "end;\n"
                "begin\n"
                "  P(5);\n"
                "end.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out.get("SCK2.EXE")
print("exe:", len(exe) if exe else None)
if exe is None:
    print(out.get("SCK2.LOG", b"")[:300]); sys.exit()
mz = parse_mz(exe)
img = mz.image
import re
for m in re.finditer(b"\x55\x89\xe5\x31\xc0\x9a", img):
    i = m.start()
    print(f"frame+check at {i:#x}:", img[i:i+11].hex())
