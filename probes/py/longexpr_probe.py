"""LongInt +/- chain codegen: how TPC lowers mixed expressions (TP 7.01).

LONGEXPR pins, in one DOSBox session, what TPC emits for
LongInt-valued `+`/`-` chains over Integer sides, Random
calls, and byte products: the island shape (L01, MONFREE
control), the addend variants (L02/L03: the `+ 1` must fold
as a piece, not a new monolith), two spills (L04),
parenthesized composite operands (L05/L08), variable limits
(L06), Word sides (L07), the old-monolith controls (L09/L10/
L11), full-long stores (L12), tail constants (L13), Word
destinations (L14), value-call sides (L19-L24), computed
limits (L25), parenthesized 16-bit addend groups (L26),
sub folds (L27), and call-first commutations (L28/L29: the
fold evaluates the call first in either source order).
Each case prints its main-segment disassembly so the engine
author can read the exact piece bytes without rerunning
DOSBox.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/longexpr_probe.py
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
    "L01": "    I := I - 250 + Random(50) - 5 * ShortInt(B);\n",
    "L02": "    I := I - 250 + Random(50) + 1 - 5 * ShortInt(B);\n",
    "L03": "    I := I - 250 + Random(50) + 20 - 5 * ShortInt(B);\n",
    "L04": "    I := I + Random(10) - 3 * B - 4 * B2;\n",
    "L05": "    I := 1000 - (I + Random(5));\n",
    "L06": "    I := I - 250 + Random(G) - 5 * ShortInt(B);\n",
    "L07": "    I := I + W + Random(5);\n",
    "L08": "    I := G - ((I + Random(5)) - H);\n",
    "L09": "    I := Random(10) - I;\n",
    "L10": "    I := I + Random(10);\n",
    "L11": "    I := I + 250 - Random(5);\n",
    "L12": "    L := I + Random(5);\n",
    "L13": "    I := I - Random(5) - 250;\n",
    "L14": "    W := I + Random(5);\n",
    "L15": "    I := I + Random(10) - 5 * B;\n",
    "L16": "    I := I + Random(10) - 2 * B;\n",
    "L17": "    I := -1000 - (I + Random(5));\n",
    "L18": "    I := (G + Random(7)) - ((I + Random(5)) - H);\n",
    "L19": "    I := I + IOResult + Random(5);\n",
    "L20": "    I := I + FW(5) + Random(5);\n",
    "L21": "    I := I + FI(5) + Random(5);\n",
    "L22": "    I := I + FF(5) + Random(5);\n",
    "L23": "    I := I + FZ + Random(5);\n",
    "L24": "    L := FI(5) + Random(5);\n",
    "L25": "    I := I + Random(G + 5);\n",
    "L26": "    I := I - (Random(20) + 20);\n",
    "L27": "    I := FI(5) - I + Random(5);\n",
    "L28": "    I := IOResult + I + Random(5);\n",
    "L29": "    I := FI(5) + I + Random(5);\n",
}

TEMPLATE = """program %s;
var I, J, G, H: Integer; W: Word; B, B2: Byte; L: LongInt;
function FW(A: Word): Word;
begin
  FW := A + 1;
end;
function FI(A: Word): Integer;
begin
  FI := A + 1;
end;
function FF(A: Word): Word; far;
begin
  FF := A + 1;
end;
function FZ: Word;
begin
  FZ := 42;
end;
begin
  I := 1000; J := 7; G := 70; H := 9; W := 11; B := 7; B2 := 3;
  Randomize;
%s  W := H;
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
    out = dosbox.compile_all("7.01", srcs, timeout=500)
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
    print("LONGEXPR-PROBE-OK" if good else "LONGEXPR-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
