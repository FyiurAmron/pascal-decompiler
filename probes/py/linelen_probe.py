"""Probe TPC 7.01 source-line length limit (129D long literals).

129D's span 2C22 carries a ~110-char literal whose single-line
WriteLn reaches ~123 columns; the emitter caps source lines at a
conservative 120. LL builds WriteLn statements at exact widths
120/124/126/127/128/130 (padded literals) in separate procedures
to find the true Error 11 threshold: everything at or below it is
fair game for single-line emission, folding only past it.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/linelen_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

PROCS = []
for width in (120, 124, 126, 127, 128, 130):
    lit = "x" * (width - len("  WriteLn('');"))
    PROCS.append(f"procedure P{width};\nbegin\n  WriteLn('{lit}');\nend;")

LL = """unit LL;
interface
%s
implementation
var T: Text;
%s
end.
""" % ("\n".join(f"procedure P{w}; far;" for w in (120, 124, 126, 127, 128, 130)),
       "\n".join(PROCS))

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LL": LL})
    if "LL.TPU" not in out:
        log = out.get("LL.LOG", b"").decode("latin1")
        err = [l for l in log.splitlines() if "Error" in l]
        print("LL FAILED:", err[:6])
        for block in parse_tpu(out.get("LL.TPU", b"")).blocks if "LL.TPU" in out else []:
            print("LL block", len(block.code))
    else:
        print("LL COMPILED CLEAN")
        for block in parse_tpu(out["LL.TPU"]).blocks:
            print("LL block", len(block.code), block.code.hex(" ")[:80])
