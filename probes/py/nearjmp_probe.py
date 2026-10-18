"""Probe 7.01 forced-near jump spellings (shortenable db jumps).

NEARJMP compiles candidate BASM spellings for a near jump to a
label inside short range: plain `jmp L`, `db 0E9h` + a
`$`-computed displacement word, and a `goto`. Prints the bytes
so the machinery can render shortenable near jumps readably
without letting the assembler shorten them.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearjmp_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

NEARJMP = """program NEARJMP;
label L1, L2, L3;
var W: Word;
begin
  asm
    jmp L1
  end;
  W := 1;
  L1: W := 2;
  asm
    db 0E9h
    dw L2 - $ - 2
  end;
  W := 3;
  L2: W := 4;
  goto L3;
  W := 5;
  L3: W := 6;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NEARJMP": NEARJMP})
    if "NEARJMP.EXE" not in out:
        print("FAILED", out.get("NEARJMP.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["NEARJMP.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
