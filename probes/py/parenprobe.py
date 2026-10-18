import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmts = {
 "P1": "W := (B + $2DF) - W2;",
 "P2": "writeln(T, 'A fairly long literal string here', (B + $2DF) - W2, 'tail');",
 "P3": "W := B + $2DF - W2;",
 "P4": "writeln(T, 'A fairly long literal string here', B + $2DF - W2, 'tail');",
 "P5": "L := (B + $2DF) - W2;",
}
srcs = {}
for k, v in stmts.items():
    if k.startswith("P") and k[1].isdigit() and False:
        pass
    if k in ("P2", "P4"):
        srcs[k] = (f"program {k};\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  {v}\n  Close(T);\nend.\n")
    else:
        decl = "var B: ShortInt; W2: Word; W: Word; L: LongInt;"
        srcs[k] = f"program {k};\n{decl}\nbegin\n  {v}\n  W2 := W;\nend.\n"
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    seq = [(f"{i.addr:04x}", i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bda") or i.text in ("cwde", "cdq")]
    print(f"== {k}: {stmts[k]}")
    for a, r, t in seq:
        print(f"   {a} {r:10s} {t}")
