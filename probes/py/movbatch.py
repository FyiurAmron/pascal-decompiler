import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
decls = "var B: ShortInt; IB: Integer; W1, W2, W: Word; L: LongInt;"
exprs = {
 "E0": None,
 "E1": "W := B + ($2DF - W2);",
 "E2": "W := ($2DF - W2) + B;",
 "E3": "W := B + W1 - W2;",
 "E4": "W := W1 + B - W2;",
 "E5": "W := (B + W1) - W2;",
 "E6": "L := B + ($2DF - W2);",
 "E7": "L := ($2DF - W2) + B;",
 "E8": "W := IB + ($2DF - W2);",
 "E9": "W := ($2DF - W2) + IB;",
 "EA": "L := IB + ($2DF - W2);",
 "EB": "W := W1 - W2 + B;",
 "EC": "I2 := B + ($2DF - W2);",
}
srcs = {}
for k, e in exprs.items():
    d = decls + (" var I2: Integer;" if k == "EC" else "")
    body = (f"  {e}" if e else "  W := W;") + "\n  W1 := W;"
    srcs[k] = f"program {k};\n{d}\nbegin\n{body}\nend.\n"
out = dosbox.compile_all("7.0", srcs, timeout=600)
forms = ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bc1", "8bda", "8bd3", "8bca")
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    mz = parse_mz(exe)
    c = Counter()
    for ins in disassemble(mz.image, 0, set()):
        if ins.raw.hex() in forms:
            c[ins.raw.hex()] += 1
    print(k, dict(sorted(c.items())))
