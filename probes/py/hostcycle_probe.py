"""Host/guest uses shapes and TPC's make mode (TP 7.0/7.01).

The game's shared data record lives in one unit (the host) that
the other units (the guests) name in their globals, while the
host calls the guests. The reconstruction adds the host to a
guest's uses; the question is which section may carry that edge
so TPC still builds the pair.

Shapes probed:
  A: both edges in the implementation section (the probe's
     mutual implementation uses) - known to build.
  B: the host's edge in its interface, the guest's edge in its
     implementation - the shape the host/guest pair needs.
  C: both edges in the interface section - the fatal shape
     ("Error 68: Circular unit reference").

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/hostcycle_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox

HOST = "unit HA;\ninterface\n%sprocedure PA;\nimplementation\n%s" \
       "procedure PA; begin PB; end;\nend.\n"
GUEST = "unit HB;\ninterface\nprocedure PB;\nimplementation\nuses HA;\n" \
        "procedure PB; begin PA; end;\nend.\n"
MAIN = "program HMAIN;\nuses HA, HB;\nbegin\n  PA;\nend.\n"

SHAPES = {
    "A both-implementation": (HOST % ("", "uses HB;\n"),
                              GUEST),
    "B host-interface": (HOST % ("uses HB;\n", ""), GUEST),
    "C both-interface": (HOST % ("uses HB;\n", ""),
                         GUEST.replace("implementation\nuses HA;",
                                       "interface\nuses HA;")),
}


def _run(version):
    good = True
    for label, (host, guest) in SHAPES.items():
        out = dosbox.compile_make(version, {"HA": host, "HB": guest,
                                             "HMAIN": MAIN},
                                  "HMAIN", timeout=600)
        built = sorted(k for k in out if k.endswith(".TPU"))
        exe = "HMAIN.EXE" in out
        errors = [line.strip() for line in
                  out.get("HMAIN.LOG", b"").decode("latin1", "replace")
                  .splitlines() if "rror" in line]
        print(f"{version} {label}: tpus {built} exe {exe} errors {errors}")
        if label.startswith("A") or label.startswith("B"):
            good = good and exe
        else:
            good = good and not exe
    return good


if __name__ == "__main__":
    ok = True
    for name in ("7.0", "7.01"):
        ok = _run(name) and ok
    print("HOSTCYCLE-PROBE-OK" if ok else "HOSTCYCLE-PROBE-FAILED")
    raise SystemExit(0 if ok else 1)
