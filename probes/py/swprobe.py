import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmt = "writeln(T, 'A fairly long literal string here', $2DF - W2 + B);"
srcs = {
 "SR": ("program SR;\n{$R+}\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  " + stmt + "\n  Close(T);\nend.\n"),
 "SQ": ("program SQ;\n{$Q+}\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  " + stmt + "\n  Close(T);\nend.\n"),
 "SRQ": ("program SRQ;\n{$R+}{$Q+}\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  " + stmt + "\n  Close(T);\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    seq = [(f"{i.addr:04x}", i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bda") or i.text in ("cwde", "cdq")]
    print(f"== {k}:")
    for a, r, t in seq:
        print(f"   {a} {r:10s} {t}")
