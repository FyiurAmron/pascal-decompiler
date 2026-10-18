import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmts = {
 "W1": "writeln(T, $2DF - W2 + B);",
 "W2": "writeln(T, B + ($2DF - W2));",
 "W3": "writeln(T, 'X', $2DF - W2 + B);",
}
srcs = {k: (f"program {k};\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n"
            f"  Assign(T, '');\n  Rewrite(T);\n  {v}\n  Close(T);\nend.\n")
        for k, v in stmts.items()}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    seq = [(f"{i.raw.hex()}", i.text) for i in code
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0") or i.text in ("cwde",)]
    print(f"== {k}: {stmts[k]}")
    for raw, text in seq:
        print(f"   {raw:10s} {text}")
