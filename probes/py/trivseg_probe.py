import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

CANDS = {
    "TRIV": "program TRIV;\nbegin\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
mz = parse_mz(out["TRIV.EXE"])
print("TRIV size:", len(out["TRIV.EXE"]))
print("segments:", [hex(s) for s, e in mz.relocation_segment_ranges()])
print("relocs:", len(mz.relocs))
