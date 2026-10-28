"""Immediate-first word-product table index (game 0D57:P0C13 shape).

Hypothesis: TPC spells a Word counter's stride multiply as
`mov ax, K ; mul word [I]` instead of loading the counter
into AX first. I1 pins it for a record string-field load
into a string dest (the game 0D57:P0C13/P0FC7 shape:
`mov ax, 68h ; mul [bp-106h] ; mov di, ax ; add di, BASE`
plus the DS far arm). I2 pins the frame-counter variant.
Compiled with 7.0.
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
    # I1: global word counter, record string field
    "I1": ("program I1;\n"
           "type R = record\n"
           "  A: Word;\n"
           "  F: string[8];\n"
           "end;\n"
           "var T: array[1..10] of R;\n"
           "var I: Word;\n"
           "var D: string;\n"
           "begin\n"
           "  I := 3;\n"
           "  D := T[I].F;\n"
           "end.\n"),
    # I2: frame word counter
    "I2": ("program I2;\n"
           "type R = record\n"
           "  A: Word;\n"
           "  F: string[8];\n"
           "end;\n"
           "procedure P(I: Word); far;\n"
           "var T: array[1..10] of R;\n"
           "var D: string;\n"
           "begin\n"
           "  D := T[I].F;\n"
           "end;\n"
           "begin\n"
           "  P(3);\n"
           "end.\n"),
}


def chain_of(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "mul" and n > 0 \
                and ins[n - 1].raw[:1] == b"\xb8":
            return [(i.addr, i.text, i.raw.hex(" "))
                    for i in ins[n - 1:n + 6]]
    raise AssertionError((name, "no immediate-first mul chain"))


def main():
    out = dosbox.compile_all("7.0", CASES, timeout=600)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print("COMPILE-FAIL", name,
                  [line.strip() for line in log.splitlines()
                   if "Error" in line][:2])
            raise SystemExit(1)
    for name in CASES:
        seq = chain_of(name, out[name + ".EXE"])
        print(name, seq)
        texts = [t for _, t, _ in seq]
        raws = [r for _, _, r in seq]
        # mov ax, K ; mul word [I] ; mov di, ax ; add di, BASE
        assert texts[0].startswith("mov ax, ")
        assert texts[1].startswith("mul word ptr ")
        assert raws[2] == "8b f8" and (texts[3].startswith("add di, ")
                                        or texts[3].startswith("lea di, "))
    print("IMMFIRST-OK (immediate-first word product opens table arms)")


if __name__ == "__main__":
    main()
