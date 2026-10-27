"""Computed and pushed Random limits (TP 7.01).

Game OTCHLAN TPD13ED blocks `.2D8D` pass a whole `Trunc(...)`
expression as the Random limit (`push ax` with the value already
in ax), while RNDAR B10/B11 cover `Random(V + C)` and
`Random(V * 2)`. The battery pins how TPC orders a computed
limit against the push and the call:
  L1  G := Random(Trunc(L / 2.0));
  L2  G := Random(X + 10);
  L3  G := Random(V * 2);
  L4  G := Random(Random(10));

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rndlim_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "L1": "    G := Random(Trunc(L / 2.0));\n",
    "L2": "    G := Random(X + 10);\n",
    "L3": "    G := Random(V * 2);\n",
    "L4": "    G := Random(Random(10));\n",
}

TEMPLATE = """program %s;
var G: Word; V: Word; X: Integer; L: Integer;
begin
%s  G := G + L;
end.
"""

def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    print("== %s" % name)
    started = False
    for ins in insns:
        if not started:
            if ins.mnemonic != "mov":
                continue
            started = True
        print("    %04X %-22s %s" % (ins.addr, ins.raw.hex(" "),
                                     ins.text))
        if started and ins.mnemonic == "mov" \
                and "es:[di], ax" in ins.text:
            break

def main():
    srcs = {name: TEMPLATE % (name, body)
            for name, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=600)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print(name, "REJECTED:",
                  [line for line in log.splitlines()
                   if "rror" in line][:2])
            good = False
            continue
        show(name, out[name + ".EXE"])
    print("RNDLIM-PROBE-OK" if good else "RNDLIM-PROBE-FAILED")
    return 0 if good else 1

if __name__ == "__main__":
    raise SystemExit(main())
