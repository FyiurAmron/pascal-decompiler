"""BP7PAT dynamic probe: usage discovery, then patch a scratch Crt EXE."""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "build/tmp")
from rte200_dosrun import run_dos
from tpdecomp.dosbox import compile_all
import _rte200

R = "build/tmp/rte200"
got = _rte200.member("bppat102.zip", "BP7PAT.EXE",
                     "x/bppat102/BP7PAT.EXE")
if got is None:
    _rte200.skip("BP7PAT.EXE")
bp7pat = got.read_bytes()

# 1. usage: run bare + /? capturing stdout
for args in ("", " /?"):
    out = run_dos({"BP7PAT.EXE": bp7pat},
                  [f"BP7PAT.EXE{args} > OUT.LOG"],
                  keep=("OUT.LOG",))
    log = out.get("OUT.LOG", b"").decode("latin1", "replace")
    print(f"===== BP7PAT.EXE{args} -> OUT.LOG =====")
    print(log[:2000])
