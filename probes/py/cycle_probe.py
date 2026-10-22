"""Mutual unit references and TPC's make mode (TP 7.0/7.01).

Hypothesis: two units whose *implementation* sections use each
other form a uses cycle that a single-pass compile cannot
order (neither unit's TPU exists first), but `tpc /M` orders
the units itself and builds both. An *interface* uses cycle is
a different matter: the interface section is written into the
TPU, so it needs the partner's TPU first.

The OTCHLAN units 0D57 and 13ED call each other (0D57 -> 13ED
six times, 13ED -> 0D57 eighteen times), and the game's shared
global record lives in one unit whose callers name its vars, so
the default build parks those units instead of compiling them.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/cycle_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox

IMPL_CYCLE = {
    "UA": "unit UA;\ninterface\nprocedure PA;\nimplementation\n"
          "uses UB;\nprocedure PA; begin PB; end;\nend.\n",
    "UB": "unit UB;\ninterface\nprocedure PB;\nimplementation\n"
          "uses UA;\nprocedure PB; begin PA; end;\nend.\n",
    "UMAIN": "program UMAIN;\nuses UA, UB;\nbegin\n  PA;\nend.\n",
}

IFACE_CYCLE = {
    "VA": "unit VA;\ninterface\nuses VB;\nprocedure PA;\n"
          "implementation\nprocedure PA; begin PB; end;\nend.\n",
    "VB": "unit VB;\ninterface\nuses VA;\nprocedure PB;\n"
          "implementation\nprocedure PB; begin PA; end;\nend.\n",
    "VMAIN": "program VMAIN;\nuses VA, VB;\nbegin\n  PA;\nend.\n",
}


def _log(out, name):
    text = out.get(name + ".LOG", b"").decode("latin1", "replace")
    return [line.strip() for line in text.splitlines() if "rror" in line]


def _run(version):
    good = True
    for label, sources, main in (("impl", IMPL_CYCLE, "UMAIN"),
                                  ("iface", IFACE_CYCLE, "VMAIN")):
        out = dosbox.compile_make(version, sources, main, timeout=600)
        built = sorted(k for k in out if k.endswith(".TPU"))
        exe = main + ".EXE" in out
        print(f"{version} {label}: tpus {built} exe {exe}"
              f" errors {_log(out, main)}")
        if label == "impl":
            good = good and len(built) == 2 and exe
        else:
            # The interface cycle must not build: the interface
            # section needs the partner's TPU.
            good = good and not exe
    return good


if __name__ == "__main__":
    ok = True
    for name in ("7.0", "7.01"):
        ok = _run(name) and ok
    print("CYCLE-PROBE-OK" if ok else "CYCLE-PROBE-FAILED")
    raise SystemExit(0 if ok else 1)
