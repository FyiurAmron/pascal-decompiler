import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {"BP": ("program BP;\nvar B: Byte; W, I2: Word; I: Integer;\n"
               "procedure P2(X: Byte); begin W := X; end;\n"
               "begin\n  W := B;\n  I := B;\n  if B = 5 then W := 1;\n"
               "  P2(B);\n  W := B + 1;\nend.\n")}
out = dosbox.compile_all("7.0", srcs, timeout=600)
art, split, _, _, relocs = analyse(out["BP.EXE"])
for i in _verified_code(split, relocs):
    if i.raw.hex() in ("98", "30e4") or (i.mnemonic == "mov" and "al" in i.text):
        print(f"  {i.addr:04x} {i.raw.hex():10s} {i.text}")
