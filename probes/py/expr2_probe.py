"""Probe 7.01 integer expression stores and mixed kinds (step 2).

EXPR2 pins the kind rules: same-kind Integer chains stay 16-bit,
mixed word/integer operands widen (ARTOP3), and the mul spelling
per kind. Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/expr2_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

EXPR2 = """program EXPR2;
var
  W, A, B: Word;
  I, J, K: Integer;
begin
  I := I + J + K - 5;
  I := 10 * J + K;
  I := J * 2 + I - 3;
  W := W + A * 2;
  W := A * 2 + W;
  I := J * K;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"EXPR2": EXPR2})
    if "EXPR2.EXE" not in out:
        print("FAILED", out.get("EXPR2.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["EXPR2.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
