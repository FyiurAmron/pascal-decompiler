import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from collections import Counter
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code
src = {"HELPERS": (
    "program HELPERS;\n"
    "var t: Text; s: string; i: Integer;\n"
    "procedure P;\n"
    "var x: Integer;\n"
    "begin\n"
    "  x := 0;\n"
    "  if s = 'B' then i := 1;\n"
    "  i := Random(10);\n"
    "  x := i;\n"
    "end;\n"
    "begin\n"
    "  Assign(t, '');\n"
    "  Rewrite(t);\n"
    "  writeln(t, 'A', 42);\n"
    "  P;\n"
    "  Close(t);\n"
    "end.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out["HELPERS.EXE"]
mz = parse_mz(exe)
art, split, sys_seg, _, relocs = analyse(exe)
from tpdecomp.reconstruct import _procedure_spans
print("sys_seg:", hex(sys_seg), "spans:", [(hex(a), hex(b)) for a, b in _procedure_spans(split.pre_entry)])
code = _verified_code(split, relocs)
calls = Counter(o for i in code if i.far_call is not None and i.far_call[0] == sys_seg for o in [i.far_call[1]])
for o, n in sorted(calls.items()):
    print(f"  {o:04X} x{n}")
