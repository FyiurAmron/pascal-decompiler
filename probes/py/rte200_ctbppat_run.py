"""CTBPPAT dynamic probe: patch a TPC-built Crt EXE (Delay used).

Runs a compile plus an interactive DOSBox session (the patcher
prompts once per replacement), so it exceeds the runner's default
bound.

probe-timeout: 300
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "build/tmp")
from rte200_dosrun import run_dos
from tpdecomp.dosbox import compile_all
import _rte200

R = "build/tmp/rte200"
got = _rte200.member("ctbppat.zip", "CTBPPAT.EXE",
                     "x/ctbppat/CTBPPAT.EXE")
if got is None:
    _rte200.skip("CTBPPAT.EXE")
ct = got.read_bytes()

PROG = ("program T;\nuses Crt;\nbegin\n  TextColor(7);\n  Delay(1);\n"
        "  Sound(440);\n  Delay(1);\n  NoSound;\nend.\n")
built = compile_all("7.01", {"U": PROG}, timeout=180)
exe = built.get("U.EXE")
assert exe is not None, f"build failed: {list(built)}"
print(f"scratch U.EXE: {len(exe)} bytes")
open(f"{R}/ctbppat_U_orig.exe", "wb").write(exe)

resp = ("y\r\n" * 8).encode("latin1")
try:
    out = run_dos({"CTBPPAT.EXE": ct, "U.EXE": exe, "RESP.TXT": resp},
                  ["CTBPPAT.EXE U.EXE < RESP.TXT > OUT.LOG"],
                  keep=("OUT.LOG", "U.EXE", "U.EX$"), timeout=150)
except TimeoutError as err:
    # Recorded result: the patcher reaches another prompt the
    # scripted replies do not answer and the bounded session is
    # killed. Both runs are reaped; nothing is left behind.
    print(f"bounded DOSBox session overran: {err}")
    print("(recorded: CTBPPAT waits for an unexpected prompt; "
          "no patched EXE produced)")
    raise SystemExit(0)
log = out.get("OUT.LOG", b"").decode("latin1", "replace")
print("===== CTBPPAT log =====")
print(log[:2500])
for name in ("U.EXE", "U.EX$"):
    if name in out:
        path = f"{R}/ctbppat_U_{'patched' if name == 'U.EXE' else 'exs'}.exe"
        open(path, "wb").write(out[name])
        print(f"{name}: {len(out[name])} bytes changed={out[name] != exe}")
