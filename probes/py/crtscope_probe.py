"""Decisive stdlib-scope probe: does pristine stock Crt qualify as stdlib?"""
import sys
sys.path.insert(0, ".")
from tpdecomp.dosbox import compile_all
from tpdecomp.mz import parse_mz
from tpdecomp.segments import qualify_segments

SRC = "program Pristn;\nuses Crt;\nbegin\nClrScr;\nend.\n"
out = compile_all("7.01", {"PRISTN": SRC}, timeout=300)
print("outputs:", sorted(out.keys()))
if "PRISTN.EXE" not in out:
    print(out.get("PRISTN.LOG", b"")[-1000:].decode("latin1"))
    sys.exit(1)
for s in qualify_segments(out["PRISTN.EXE"]):
    print(f"  {s.paragraph:04X} size={s.size} kind={s.kind} tpl={s.tpl_hit}")
