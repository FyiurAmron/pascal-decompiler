"""Random-fed Trunc operands (TP 7.01).

Game OTCHLAN TPD13ED block `.1E7B` truncates `Random(10)` twice:
`X - Trunc(Random(10)) - Y` where the first Random result rides
in cx untouched from the call through `xor dx, dx` (the trunc's
zeroing, with no dx use between) to `sub ax, cx`. The hypothesis
is that TPC evaluates the Random call inline into the leftover
register when the value feeds a trunc directly: `mov ax, N ;
push ax ; call Random ; mov cx, ax ; mov bx, dx` with no push,
no int_to_real, and the trunc consuming cx:bx through the usual
epilogue.

Game shape: TPC evaluates the Random call inline when its value
feeds a trunc directly (`mov ax, N ; push ax ; call Random ;
xor dx, dx ; call int_to_real` with the epilogue naming cx:bx -
note F1's push/pop pair keeps the leftover Y on the stack while
the game keeps no such spill). The probe compiles three shapes
and prints their bytes:
  F1  W := X - Trunc(Random(10)) - Y;
  F2  W := X - Y - Trunc(Random(10));
  F3  H := Trunc(Random(10));

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/randfeed_probe.py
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
    "F1": "    W := X - Trunc(Random(10)) - Y;\n",
    "F2": "    W := X - Y - Trunc(Random(10));\n",
    "F3": "    H := Trunc(Random(10));\n",
}

TEMPLATE = """program %s;
var G: Integer; H: Integer;
procedure P(X: Integer; Y: Integer; var W: Integer); far;
begin
%s  W := H;
end;
begin
  P(G, G, G);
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
        if ins.mnemonic == "mov" and started \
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
            good = True
            continue
        show(name, out[name + ".EXE"])
    print("RANDFEED-PROBE-OK" if good else "RANDFEED-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
