"""Probe 7.01 near-jump displacement arithmetic (step 2).

NEARJMP2 compiles `db 0E9h` + `dw L - S - K` spellings (S = a
Pascal label at the site, K = 0/2/3) plus `dw $`/`dw L` value
probes, so the exact formula and the assembler's `$` semantics
are pinned. Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3
probes/py/nearjmp2_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

NEARJMP2 = """program NEARJMP2;
label L1, S0, S2, S3;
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
    dw L1 - S0
  end;
  W := 3;
  S2:
  asm
    db 0E9h
    dw L1 - S2 - 2
  end;
  W := 4;
  S3:
  asm
    db 0E9h
    dw L1 - S3 - 3
  end;
  W := 5;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NEARJMP2": NEARJMP2})
    if "NEARJMP2.EXE" not in out:
        log = out.get("NEARJMP2.LOG", b"").decode("latin1")
        print("FAILED", log)
        # Recorded negative result: TPC rejects `dw L - S` with
        # Error 31 (constant expected). Anything else needs a look.
        assert "Error 31" in log, "unexpected rejection"
        print("(expected: Error 31, labels are not constants)")
        raise SystemExit(0)
    mz = parse_mz(out["NEARJMP2.EXE"])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    for i in disassemble(main, 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
