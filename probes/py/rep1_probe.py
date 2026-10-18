"""Probe 7.01 repeat/until lowering (control-flow step 2).

REP1 compiles near-body repeats (equality, inequality, and
relational over Word/Integer, plus a KeyPressed boolean) and one
far-body repeat (200+ bytes) to see whether TPC tests the exit
inline with a backward jump or with the game's forward-exit
plus back-jump pair. Only lowerings byte-identical to game
shapes become recognizers.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rep1_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"  W := W + {100 + i};" for i in range(40))
REP1 = f"""program REP1;
uses Crt;
var
  W: Word;
  I: Integer;
begin
  repeat W := W + 1; until W = 10;
  repeat W := W + 1; until W <> 10;
  repeat W := W + 1; until W > 10;
  repeat I := I + 1; until I < 0;
  repeat W := W + 1; until KeyPressed;
  repeat
{PADS}
  until W = 500;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"REP1": REP1})
    if "REP1.EXE" not in out:
        print("FAILED", out.get("REP1.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["REP1.EXE"])
    lo, hi = main_segment(mz)
    started = False
    shown = 0
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.mnemonic in ("cmp", "mov") and not i.reloc:
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
        shown += 1
        if shown > 70:
            break
