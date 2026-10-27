"""Word-minuend Random combines: which source spells force the long form (TP 7.01).

Game OTCHLAN TPD13ED blocks `.523/.902` widen a Word minuend with
cwd before the combine, but plain `W - (Random(20) + 20)` recompiles
to the word form (`mov dx, ax`). Candidates: explicit Integer()
casts on the minuend or the whole left side.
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
    "W1": "    W := W - (Random(20) + 20);\n",
    "W2": "    W := Integer(W) - (Random(20) + 20);\n",
    "W3": "    W := (W - 40) - Random(10);\n",
    "W4": "    W := Integer(W - 40) - Random(10);\n",
    "W5": "    W := Integer(W) - 40 - Random(10);\n",
    "W6": "    W := W - Random(10) - 40;\n",
}

TEMPLATE = """program %s;
var G: Word; W: Word; H: Integer;
begin
%s  H := G;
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
    print("RNDW-PROBE-OK" if good else "RNDW-PROBE-FAILED")
    return 0 if good else 1

if __name__ == "__main__":
    raise SystemExit(main())
