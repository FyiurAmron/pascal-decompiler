import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {
 "L1": ("program L1;\nvar W: Word;\nprocedure P;\nvar LB: Byte; LW2, LW: Word;\n"
        "begin\n  LW := LB + ($2DF - LW2);\n  W := LW;\nend;\nbegin\n  P;\nend.\n"),
 "L2": ("program L2;\nvar W: Word;\nprocedure Q(A, B: Word);\nbegin\n  W := A - B;\nend;\n"
        "procedure P;\nvar LB1, LB2: Byte;\nbegin\n  Q(LB1 + 8, LB2 - 6);\nend;\nbegin\n  P;\nend.\n"),
 "L3": ("program L3;\nvar T: Text; W: Word;\nprocedure P(var T: Text);\nvar LB: Byte; LW2: Word;\n"
        "begin\n  writeln(T, 'A fairly long literal string here', $2DF - LW2 + LB, 'tail');\nend;\n"
        "begin\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    seq = [(f"{i.addr:04x}", i.raw.hex(), i.text) for i in _verified_code(split, relocs)
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "2bc2", "29d0")]
    print(f"== {k}:")
    for a, r, t in seq:
        print(f"   {a} {r:10s} {t}")
