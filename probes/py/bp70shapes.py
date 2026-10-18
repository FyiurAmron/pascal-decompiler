import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import os
os.environ["TP70_DIR"] = "tools/tp70"
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
print("compiler:", dosbox.compiler_dir("7.0"))
srcs = {
 "QCMP": ("program QCMP;\nvar G0564: string;\nprocedure P;\nconst C0 = 'ZABIJ OWCZAREK';\n"
          "begin\n  if G0564 = C0 then G0564 := '';\nend;\nbegin\n  P;\nend.\n"),
 "QWRT": ("program QWRT;\nvar G07A2: Text;\nprocedure P;\nconst C1 = 'GDY NAGLE MESSAGE HERE';\n"
          "begin\n  writeln(G07A2, C1);\nend;\nbegin\n  P;\nend.\n"),
 "QWRT2": ("program QWRT2;\nvar G07A2: Text; GW: Word; GB: ShortInt;\nprocedure P;\nconst C1 = 'GDY NAGLE MESSAGE HERE';\n"
           "begin\n  writeln(G07A2, C1, $2DF - GW + GB, 'tail');\nend;\nbegin\n  P;\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    интерес = [(f"{i.addr:04x}", i.raw.hex(), i.text) for i in code
           if i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0")
           or (i.far_call is not None and i.far_call[0] == sys_seg)]
    print(f"== {k} sys={sys_seg:#x}:")
    for a, r, t in интерес:
        print(f"   {a} {r:10s} {t}")
