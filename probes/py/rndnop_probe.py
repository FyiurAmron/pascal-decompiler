"""Nop-padded Random combines (TP 7.01).

Game OTCHLAN 0D57:4857 holds `call Random ; mov dx, ax ;
mov al, [L] ; xor ah, ah ; nop ; nop ; mov [L], al`, and
0D57:49EF holds `call Random ; xor dx, dx ; mov cx, ax ;
mov bx, dx ; mov ax, [X] ; cwd ; nop x4 ; mov [X], ax`.
The hypothesis is that TPC emits a 2-byte combine there
(`add ax, dx` for the first, `add/sub ax, cx ; adc/sbb dx, bx`
for the second) and the game binary carries a post-compile
patch. The probe compiles the four candidate sources and
prints the exact bytes between the load and the store:
  N1  B := B + Random(15);
  N2  B := B - Random(15);
  N3  X := X + Random(15);
  N4  X := X - Random(15);

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rndnop_probe.py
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
    "N1": "    B := B + Random(15);\n",
    "N2": "    B := B - Random(15);\n",
    "N3": "    X := X + Random(15);\n",
    "N4": "    X := X - Random(15);\n",
}

TEMPLATE = """program %s;
var G: Word; B: Byte; X: Integer;
begin
%s  G := X;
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
    print("RNDNOP-PROBE-OK" if good else "RNDNOP-PROBE-FAILED")
    return 0 if good else 1

if __name__ == "__main__":
    raise SystemExit(main())
