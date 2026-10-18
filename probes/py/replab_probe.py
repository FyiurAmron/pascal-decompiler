"""Probe 7.01 labeled repeat entry (loop escapes).

Unit 129D loops at 01FE/0366 are entered by a forward `jg`
from outside (an if around the loop), so plain `repeat` has
no single entry. This tests whether TPC accepts a Pascal
label before `repeat` and what the entry jump lowers to: an
`if...goto` into a labeled loop, plus a plain labeled loop
as control.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/replab_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "RPLAB": """program RPLAB;
var W, V: Word;
label L1;
begin
  W := 0; V := 0;
  if V > 5 then goto L1;
  W := W + 1;
L1:
  repeat
    W := W + 1;
  until W > 10;
  V := V + 1;
end.
""",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            print("  %04X %-16s %s" % (i.addr, i.raw.hex(" "), i.text))
