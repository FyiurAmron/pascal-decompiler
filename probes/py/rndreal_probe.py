"""Random-driven Real expressions (TP 7.01).

Game OTCHLAN TPD13ED feeds whole Real expressions from Random:
a Trunc-of-division whose divisor is `Random(9) + 1` (blocks
`.1AF9`, `.1F1F`, `.2400`) and a `Trunc(...) * const * X` chain
whose numerator comes from a Random-fed convert (blocks
`.2D8D`, `.2E6E`, ...). The battery pins, for each source form,
the exact prologue bytes: how the Random result crosses into
the Real accumulator, which spills the compiler keeps, and how
the divisor pops name the block-34 convention.

Cases:
  Q1  X := X - Trunc(X / (Random(9) + 1));
  Q2  X := X + Trunc(X / (Random(9) + 1));
  Q3  H := Trunc(X / (Random(9) + 1));
  Q4  Y := X - Trunc(Trunc(L / 2.0) * 1.0 * X);

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rndreal_probe.py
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
    "Q1": "    X := X - Trunc(X / (Random(9) + 1));\n",
    "Q2": "    X := X + Trunc(X / (Random(9) + 1));\n",
    "Q3": "    H := Trunc(X / (Random(9) + 1));\n",
    "Q4": "    Y := X - Trunc(Trunc(L / 2.0) * 1.0 * X);\n",
}

TEMPLATE = """program %s;
var G: Integer; H: Integer; L: Integer; X: Integer; Y: Integer;
begin
%s  G := H;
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
    print("RNDREAL-PROBE-OK" if good else "RNDREAL-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
