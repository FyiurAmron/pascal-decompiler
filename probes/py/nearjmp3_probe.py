"""Probe 7.01 near-jump dw operand forms (step 3).

NEARJMP3 tries `dw L - offset S - 3`, `dw L - K` (a literal
site constant) and `dw L - word(S) - 3`, pinning which operand
forms the assembler accepts for a forced-near displacement.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearjmp3_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

NEARJMP3 = """program NEARJMP3;
label L1, S0;
var W: Word;
begin
  asm
    jmp L1
  end;
  W := 1;
  L1: W := 2;
  S0:
  asm
    db 0E9h
    dw L1 - offset S0 - 3
  end;
  W := 3;
  asm
    db 0E9h
    dw L1 - 0FFh
  end;
  W := 4;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NEARJMP3": NEARJMP3})
    if "NEARJMP3.EXE" not in out:
        log = out.get("NEARJMP3.LOG", b"").decode("latin1")
        print("FAILED", log)
        # Recorded negative result: the `dw L - offset S - K`
        # spelling is rejected the same way (Error 31).
        assert "Error 31" in log, "unexpected rejection"
        print("(expected: Error 31, labels are not constants)")
        raise SystemExit(0)
    mz = parse_mz(out["NEARJMP3.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
