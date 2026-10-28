"""Add-adjusted table index (game 17C6:P0004 shape).

Hypothesis: TPC lowers `T[I + C]` with an `add ax, imm16`
before the stride multiply, mirroring the `sub` adjust the
W6 probe pins for `T[I - C]`. A1 pins `G46D0[L1 + 200].F0006`
(byte counter, pre-add, mul stride, explicit base). Compiled
with 7.0.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble, str_table_arm
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    # A1: add-adjusted byte index into a record string field
    # (+200 keeps the imm form; small adds take `inc` steps
    # like the copyadj probe family).
    "A1": ("program A1;\n"
           "type R = record\n"
           "  A: Word;\n"
           "  F: string[8];\n"
           "end;\n"
           "var T: array[1..210] of R;\n"
           "var I: Byte;\n"
           "var D: string;\n"
           "begin\n"
           "  I := 3;\n"
           "  D := T[I + 200].F;\n"
           "end.\n"),
}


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
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
        found = None
        for n, insn in enumerate(ins):
            try:
                got = str_table_arm(ins[n:], 0)
            except Exception:
                got = None
            if got is not None:
                found = got
                print(name, [(i.addr, i.text) for i in ins[n:n + 8]])
                break
        assert found is not None, (name, "no table arm")
        part, _ = found
        print(name, part)
        # Add adjust present (positive).
        assert part[3] > 0, (name, part)
    print("ADDADJ-OK (pre-add adjust names the counter offset)")


if __name__ == "__main__":
    main()
