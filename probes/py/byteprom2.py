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
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, srcs, timeout=600)
    exe = out.get("BP.EXE")
    art, split, _, _, relocs = analyse(exe)
    seq = [(i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("98", "30e4", "99", "31d2")]
    print(f"== {ver}:")
    from collections import Counter
    print("  ", dict(sorted(Counter(seq).items())))
