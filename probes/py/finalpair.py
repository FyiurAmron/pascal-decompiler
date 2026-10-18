import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
srcs = {
 "ASH": ("program ASH;\nvar L, R: LongInt;\nbegin\n  L := $12345678;\n"
         "  R := L shl 17;\n  R := L shr 17;\nend.\n"),
 "IOK": ("program IOK;\n{$I+}\nvar T: Text; B: ShortInt; W2: Word;\nbegin\n"
         "  Assign(T, '');\n  Rewrite(T);\n"
         "  writeln(T, 'A fairly long literal string here', $2DF - W2 + B, 'tail');\n"
         "  Close(T);\nend.\n"),
}
out = dosbox.compile_all("7.0", srcs, timeout=600)
for k in srcs:
    exe = out.get(k + ".EXE")
    if exe is None:
        print(k, "FAILED"); continue
    art, split, sys_seg, _, relocs = analyse(exe)
    code = _verified_code(split, relocs)
    print(f"== {k} sys={sys_seg:#x}:")
    for i in code:
        if (i.far_call is not None and i.far_call[0] == sys_seg) or i.raw.hex() in ("8bd0", "89c2", "03c2", "01d0") or i.text in ("cwde", "cdq"):
            print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}")
