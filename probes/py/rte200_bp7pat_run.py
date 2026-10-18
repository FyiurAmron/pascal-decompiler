"""BP7PAT dynamic probe part 2: patch a TPC-built Crt EXE, diff bytes."""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "probes")
from rte200_dosrun import run_dos
from tpdecomp.dosbox import compile_all
import _rte200

R = "build/tmp/rte200"
got = _rte200.member("bppat102.zip", "BP7PAT.EXE",
                     "x/bppat102/BP7PAT.EXE")
if got is None:
    _rte200.skip("BP7PAT.EXE")
bp7pat = got.read_bytes()

PROG = ("program T;\nuses Crt;\nbegin\n  TextColor(7);\n  Delay(1);\n"
        "  Sound(440);\n  Delay(1);\n  NoSound;\nend.\n")
built = compile_all("7.01", {"T": PROG}, timeout=180)
exe = built.get("T.EXE")
assert exe is not None, f"build failed: {list(built)}"
print(f"scratch T.EXE: {len(exe)} bytes")
open(f"{R}/bp7pat_T_orig.exe", "wb").write(exe)

out = run_dos({"BP7PAT.EXE": bp7pat, "T.EXE": exe},
              ["BP7PAT.EXE T.EXE /x > OUT.LOG"],
              keep=("OUT.LOG", "T.EXE", "T.PAT"))
log = out.get("OUT.LOG", b"").decode("latin1", "replace")
print("===== patch log =====")
print(log[:1500])
if "T.EXE" in out:
    open(f"{R}/bp7pat_T_patched.exe", "wb").write(out["T.EXE"])
    print(f"patched T.EXE: {len(out['T.EXE'])} bytes "
          f"(changed: {out['T.EXE'] != exe})")
if "T.PAT" in out:
    print(f"backup T.PAT: {len(out['T.PAT'])} bytes, "
          f"identical to orig: {out['T.PAT'] == exe}")
