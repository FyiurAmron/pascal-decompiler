import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
decls = "var B: ShortInt; W1, W2, W3, W: Word; L: LongInt; T: Text;"
func = "function F1(X: Word): Word;\nbegin\n  F1 := X + 1;\nend;\n"
stmts = {
 "H1": "W := F1(W2) + B;",
 "H2": "W := B + F1(W2);",
 "H3": "writeln(T, 'str', F1(W2) + B, 'tail');",
 "H4": "W := W1 + W2 + W3 + B;",
 "H5": "L := W1 * W2 + B;",
 "H6": "W := W1 * W2 div 3 + B;",
 "H7": "W := (W1 + W2) * (W3 - B);",
}
srcs = {}
for k, v in stmts.items():
    if k == "H3":
        srcs[k] = f"program {k};\n{decls}\n{func}begin\n  Assign(T, '');\n  Rewrite(T);\n  {v}\n  Close(T);\nend.\n"
    else:
        srcs[k] = f"program {k};\n{decls}\n{func}begin\n  {v}\n  W3 := W;\nend.\n"
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    seq = [(i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0")]
    print(k, seq if seq else "no dx/ax-form moves")
