import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
src = {"HELLO": "program HELLO;\nbegin\n  WriteLn('Hi');\nend.\n",
       "EMPTY": "program EMPTY;\nbegin\nend.\n"}
out = dosbox.compile_all("7.0", src, timeout=300)
for name in src:
    exe = out.get(name + ".EXE")
    if exe is None:
        print(name, "FAILED")
        continue
    mz = parse_mz(exe)
    ranges = mz.relocation_segment_ranges()
    print(name, len(exe), "ranges:", [(f"{a:04X}", f"{b:04X}") for a, b in ranges])
