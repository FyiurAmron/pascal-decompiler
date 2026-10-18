"""Probe 7.01 MIXED-kind arithmetic lowering (expression step 2).

ARTOP/ARTOP2 covered same-kind operands. The game has
`G01B2 := G018E - G01B6` with modeled kinds integer/word, whose
original bytes are pure 16-bit `a1;2b;a3` while TPC 7.01 lowers
our mixed rendering through a 32-bit form. ARTOP3 compiles every
dest/src/addend kind combination for `+`/`-` (var and const) so
the recognizers only accept combos TPC lowers to the pure
inline shape; anything else stays BASM.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/artop3_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

ARTOP3 = """program ARTOP3;
var
  W1, W2: Word;
  I1, I2: Integer;
begin
  I1 := I1 - I2;
  I1 := I1 - W1;
  I1 := W1 - I2;
  I1 := W1 - W2;
  W1 := I1 - I2;
  W1 := I1 - W1;
  W1 := W1 - I2;
  I1 := I1 + I2;
  I1 := I1 + W1;
  I1 := W1 + I2;
  I1 := W1 + W2;
  W1 := I1 + I2;
  W1 := I1 + W1;
  W1 := W1 + I2;
  W1 := I1 + 10;
  I1 := W1 + 10;
  I1 := I1 + 1;
  W1 := W1 + W2;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ARTOP3": ARTOP3})
    if "ARTOP3.EXE" not in out:
        print("FAILED", out.get("ARTOP3.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOP3.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.raw.hex() == "31c0" or (i.mnemonic == "mov" and i.raw[:1] in (b"\xa3", b"\xc7")):
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
