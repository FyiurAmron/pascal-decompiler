import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmts = {
 "BB": "writeln(T, 'A fairly long literal string here', $2DF - W2 + B, 'tail');",
}
decls = {
 "BB": "var T: Text; B: Byte; W2: Word;",
 "BC": "var T: Text; B: Byte; W2: Word;",
}
srcs = {
 "BB": ("program BB;\n" + decls["BB"] + "\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  " + stmts["BB"] + "\n  Close(T);\nend.\n"),
 "BC": ("program BC;\n" + decls["BC"] + "\nbegin\n  Assign(T, chr(0));\n  Rewrite(T);\n  writeln(T, $2DF - W2 + B);\n  Close(T);\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    seq = [(f"{i.addr:04x}", i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bda", "31e2", "33d2") or i.text in ("cwde", "cdq")]
    print(f"== {k}:")
    for a, r, t in seq:
        print(f"   {a} {r:10s} {t}")
