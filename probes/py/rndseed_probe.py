"""`RandSeed := Random(N)` stores (TP 7.01).

Game OTCHLAN 0D57:48B9/4A93 stores a zero-extended Random
result over the System.RandSeed view halves (`mov [C4h], ax ;
mov [C6h], dx`). The probe pins the source spelling and its
bytes: a plain `RandSeed := Random(N)` with an immediate and
an addend case.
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
    "D1": "    RandSeed := Random(5235);\n",
    "D2": "    RandSeed := Random(10) + 1;\n",
}

TEMPLATE = """program %s;
var G: Word;
begin
%s  G := 1;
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
    print("RNDSEED-PROBE-OK" if good else "RNDSEED-PROBE-FAILED")
    return 0 if good else 1

if __name__ == "__main__":
    raise SystemExit(main())
