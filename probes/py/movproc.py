import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
exprs = {
 "E1": "W := B + ($2DF - W2);",
 "E2": "W := ($2DF - W2) + B;",
 "E3": "W := B + W1 - W2;",
 "E6": "L := B + ($2DF - W2);",
 "E8": "W := IB + ($2DF - W2);",
}
srcs = {}
for k, e in exprs.items():
    srcs[k] = (f"program {k};\nvar B: ShortInt; IB: Integer; W1, W2, W: Word; L: LongInt;\n"
               f"begin\n  {e}\n  W1 := W;\nend.\n")
    srcs[k + "P"] = (f"program {k}P;\nvar B: ShortInt; IB: Integer; W1, W2, W: Word; L: LongInt;\n"
                     f"procedure P;\nvar X, Y: Integer;\nbegin\n  X := Y + 1;\n  {e}\n  W1 := W;\nend;\n"
                     f"begin\n  P;\nend.\n")
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    hits = [(f"{i.raw.hex()}", i.text) for i in _verified_code(split, relocs)
            if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0")]
    print(k, hits if hits else "no dx/ax-form moves")
