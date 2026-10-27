"""Random in every reasonable expression position (TP 7.01).

RNDX pins, in one DOSBox session, what TPC emits for `Random(N)`
inside every arithmetic/statement shape the game needs: standalone
stores (global, frame-local, far-var-parameter), addends
(`+ 1`, `+ 2`, `+ C`), chains (`- C`, `+ C - D`), subtraction,
multiplication, division, `mod`, operands of both sides,
byte-fed and frame/array-index sources, Random-in-Random,
comparisons, call arguments, `if` conditions, trunc/real
contexts, and the seeded/direct RandSeed stores. Each case prints
its disassembly between markers so the matcher author can read
the exact bytes without rerunning DOSBox; the verdict lines at
the end assert every case compiled.

Case naming: `R` real/standalone stores, `A` addend chains,
`M` mul/div/mod, `B` both-sides/byte/frame/index sources,
`C` conditions and calls, `T` trunc/real contexts,
`S` RandSeed stores. A16/A17 are the reversed two-call
falsification: `Random(20)+Random(10)` must emit the 10-limit
call first (right-first evaluation), and a bytefed second call
must still lose.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/randar_probe.py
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
    # Standalone stores.
    "R01": "    G := Random(10);\n",
    "R02": "    G := Random(10) + 1;\n",
    "R03": "    G := Random(10) + 2;\n",
    "R04": "    G := Random(10) + 20;\n",
    "R05": "    G := Random(V) + V;\n",
    "R06": "    X := Random(10);\n",
    "R07": "    X := Random(10) + 3;\n",
    "R08": "    W := Random(10);\n",
    "R09": "    W := Random(10) + 1;\n",
    # Addend chains around one call.
    "A01": "    G := Random(10) + 20 - 5;\n",
    "A02": "    G := Random(10) - 5;\n",
    "A03": "    G := Random(10) - 5 + 3;\n",
    "A04": "    G := 100 - Random(10);\n",
    "A05": "    G := V - Random(10);\n",
    "A06": "    G := Random(10) + V;\n",
    "A07": "    G := Random(10) - V;\n",
    "A08": "    G := Random(V) - Random(10);\n",
    "A09": "    G := Random(10) + Random(20);\n",
    "A16": "    G := Random(20) + Random(10);\n",
    "A17": "    G := Random(10) + Random(ShortInt(B));\n",
    "A10": "    X := X + Random(10);\n",
    "A11": "    X := X - Random(10);\n",
    "A12": "    W := W + Random(10);\n",
    "A13": "    X := X - Random(10) - M;\n",
    "A14": "    G := G - Random(10) - 3;\n",
    "A15": "    X := Random(10) - X;\n",
    # Mul/div/mod.
    "M01": "    G := Random(10) * 2;\n",
    "M02": "    G := Random(10) * V;\n",
    "M03": "    G := 2 * Random(10);\n",
    "M04": "    G := Random(10) div 2;\n",
    "M05": "    G := Random(10) mod 7;\n",
    "M06": "    G := Random(10) mod V;\n",
    "M07": "    X := X * (Random(10) + 1);\n",
    "M08": "    G := (Random(10) + 1) * (Random(20) + 2);\n",
    "M09": "    G := Random(10) * Random(20);\n",
    # Sources, destinations, both sides.
    "B01": "    G := Random(B);\n",
    "B02": "    G := Random(ShortInt(B));\n",
    "B03": "    G := Random(X);\n",
    "B04": "    X := Random(B);\n",
    "B05": "    Arr[G] := Random(10);\n",
    "B06": "    G := Arr[Random(10)];\n",
    "B07": "    G := Arr[X + Random(10)];\n",
    "B08": "    G := By[Random(6)];\n",
    "B09": "    G := Random(Random(10));\n",
    "B10": "    G := Random(10 + V);\n",
    "B11": "    G := Random(V * 2);\n",
    "B12": "    W := W + Random(By[X]);\n",
    # Conditions and call arguments.
    "C01": "    if Random(10) > 5 then G := 1;\n",
    "C02": "    if X < Random(10) then G := 1;\n",
    "C03": "    while Random(10) > 5 do G := G + 1;\n",
    "C04": "    P2(Random(10));\n",
    "C05": "    P2(Random(10) + 1);\n",
    "C06": "    P2(X + Random(10));\n",
    "C07": "    Delay(Random(10));\n",
    "C08": "    G := Word(Random(10) + 256);\n",
    # Trunc/real contexts.
    "T01": "    H := Trunc(Random(10));\n",
    "T02": "    X := X - Trunc(Random(10)) - M;\n",
    "T03": "    H := Trunc(X / (Random(10) + 1));\n",
    "T04": "    R := Random(10);\n",
    # RandSeed stores.
    "S01": "    RandSeed := 52539;\n",
    # Real-context Random: a Trunc numerator over a whole
    # division (T1..T3 already cover the int forms).
    "Q01": "    X := X - Trunc(X / (Random(9) + 1));\n",
    "Q02": "    X := X + Trunc(X / (Random(9) + 1));\n",
    "Q03": "    H := Trunc(X / (Random(9) + 1));\n",
    "Q04": "    X := X - Trunc(Trunc(L / 2.0) * 1.0 * X);\n",
    # Game-shape parenthesization: the addend must stay inside
    # the Random group for the stash-then-sub combine.
    "G01": "    G := X - (Random(20) + 20);\n",
    "G02": "    G := X - 40 - Random(10);\n",
    "G03": "    G := X + (Random(10) + 1);\n",
}

TEMPLATE = """program %s;
uses Dos, Crt;
var G: Word; V: Word; B: Byte; X: Integer; M: Integer; W: Word;
    H: Integer; L: Integer; R: Real; Arr: array[0..9] of Word; By: array[0..9] of Byte;
procedure P2(A: Word); far;
begin
  G := A;
end;
begin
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
    bad = [name for name, body in CASES.items()
           if "P2(" in body and name not in ("C04", "C05", "C06")]
    assert not bad, bad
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
    print("RANDAR-PROBE-OK" if good else "RANDAR-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
