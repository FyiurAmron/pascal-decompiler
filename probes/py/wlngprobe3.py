import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
stmts = "writeln(T, 'This is a long string constant here', $2DF - W2 + B);"
srcs = {
 "WGM": f"program WGM;\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  {stmts}\n  Close(T);\nend.\n",
 "WGP": f"program WGP;\n{{$G+}}\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n  Assign(T, '');\n  Rewrite(T);\n  {stmts}\n  Close(T);\nend.\n",
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED:", out.get(k + ".LOG", b"").decode("latin1", "replace")[-200:].replace("\n", " | "))
        continue
    art, split, sys_seg, _, relocs = analyse(exe)
    print(f"== {k} sys={sys_seg:#x}:")
    for i in _verified_code(split, relocs):
        if i.text in ("cwde", "cdq") or i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0", "8bc8", "8bda") or (i.far_call is not None and i.far_call[1] in (0x701, 0x67B, 0x722, 0x789)):
            print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}")
