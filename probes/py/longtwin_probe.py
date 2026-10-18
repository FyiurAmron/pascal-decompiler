"""Probe 7.01 LongInt if-goto guard lowering (long twin step).

LONGTWIN compiles the taken-meaning guard forms the chunk twin
would render (`if L >= C then goto JOIN`, `if L > C then goto
JOIN`, `if L = 0 then goto JOIN`) plus the chain idiom, and
prints the instruction stream so long_cond can be checked against
the game sites. Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3
probes/py/longtwin_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble, long_cond

LONGTWIN = """program LONGTWIN;
label JOIN, DONE;
var L: LongInt;
begin
  L := 480;
  if L >= 480 then goto JOIN;
  if L > 480 then goto JOIN;
  if L = 0 then goto JOIN;
  if L <> 0 then goto JOIN;
  if L <= -10 then goto JOIN;
  if L < 0 then goto JOIN;
  DONE: L := 1;
  JOIN: L := 2;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LONGTWIN": LONGTWIN})
    if "LONGTWIN.EXE" not in out:
        print("FAILED", out.get("LONGTWIN.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["LONGTWIN.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    insns = disassemble(main, 0, set())
    for i in insns:
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("== recognizer rows:")
    for n, i in enumerate(insns):
        got = long_cond(insns, n)
        if got is not None and got[0] == "long":
            print("  %04X %s" % (i.addr, got))
