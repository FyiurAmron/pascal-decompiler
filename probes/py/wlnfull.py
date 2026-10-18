import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmts = {
 "W3": "writeln(T, 'X', $2DF - W2 + B);",
}
srcs = {k: (f"program {k};\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n"
            f"  Assign(T, '');\n  Rewrite(T);\n  {v}\n  Close(T);\nend.\n")
        for k, v in stmts.items()}
srcs["W2"] = ("program W2;\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n"
              "  Assign(T, '');\n  Rewrite(T);\n  writeln(T, B + ($2DF - W2));\n  Close(T);\nend.\n")
out = dosbox.compile_all("7.0", srcs, timeout=600)
print("W2 log:", out.get("W2.LOG", b"").decode("latin1", "replace")[-300:])
exe = out.get("W3.EXE")
art, split, _, _, relocs = analyse(exe)
for i in _verified_code(split, relocs):
    if 0 <= i.addr < 0x200:
        print(f"  {i.addr:04x} {i.raw.hex():12s} {i.text}")
