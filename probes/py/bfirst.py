import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {
 "BS": ("program BS;\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  writeln(T, 'A fairly long literal string here', B + ($2DF - W2), 'tail');\n  Close(T);\nend.\n"),
 "BU": ("program BU;\nvar T: Text; B: Byte; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  writeln(T, 'A fairly long literal string here', B + ($2DF - W2), 'tail');\n  Close(T);\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, _, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    started = False
    print(f"== {k}:")
    for i in code:
        if i.text.startswith("mov al,"):
            started = True
        if started:
            print(f"   {i.raw.hex():12s} {i.text}")
            if i.mnemonic == "lcall":
                break
