"""Probe 7.01 multi-op word expression stores (arithmetic step).

EXPR compiles the candidate spellings for the game's straight-line
arithmetic chains: `W := 10 * A + B` (mul by a constant-first
operand), `W := W + A + B - C` chains, `W := A * 2 + W - C`
(shl 1), and the single-op variants the earlier families do not
take. The game sites stay bytes iff TPC emits the identical
instruction sequence; only matching spellings become recognizers.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/expr_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

EXPR = """program EXPR;
var
  W, A, B, C: Word;
  I: Integer;
begin
  W := 10 * A + B;
  W := W + A + B - 5;
  W := A * 2 + W - 3;
  W := W + A + B - 14;
  W := 10 + A;
  W := A + 10;
  W := A * B + C;
  W := A + B + C;
  W := A * B;
  W := A * 2;
  W := A * 2 + B;
  W := A + B - 5;
  W := W + A * 2;
  I := I + A + B - 5;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"EXPR": EXPR})
    if "EXPR.EXE" not in out:
        print("FAILED", out.get("EXPR.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["EXPR.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    insns = disassemble(main, 0, set())
    for i in insns:
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
