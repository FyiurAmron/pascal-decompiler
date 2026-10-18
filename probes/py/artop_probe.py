"""Probe 7.01 word/long assignment-operator codegen (expression step 1).

ARTOP compiles every candidate source spelling for the game
body's straight-line arithmetic stores: `W := 0`, `W := A +/- C`,
`W := A +/- B`, `W := W +/- 1` vs `Inc/Dec(W)`, `I := ...`, and
the long forms `L := 0`, `L := L +/- C`, `L := L + W`. The game
sites stay bytes iff TPC emits the identical instruction
sequence; only matching spellings become recognizers.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/artop_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

ARTOP = """program ARTOP;
var
  W, A, B: Word;
  I: Integer;
  L: LongInt;
begin
  W := 0;
  W := A + 1;
  W := A - 1;
  W := A + 10;
  W := A - 10;
  W := A + 200;
  W := A + B;
  W := A - B;
  W := W + 1;
  W := W - 1;
  Inc(W);
  Dec(W);
  W := W + 10;
  W := W - 10;
  I := 0;
  I := I + 10;
  L := 0;
  L := L + 10;
  L := L - 10;
  L := L + 5000;
  L := L - 100;
  L := L + W;
  L := L + A;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ARTOP": ARTOP})
    if "ARTOP.EXE" not in out:
        print("FAILED", out.get("ARTOP.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOP.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    insns = disassemble(main, 0, set())
    # Skip entry glue (lcall + push bp ...); statements start at first mov.
    started = False
    for i in insns:
        if not started:
            if i.mnemonic == "mov" and i.raw[:1] in (b"\xa3", b"\xc7"):
                started = True
            elif i.raw.hex() == "31c0":
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
