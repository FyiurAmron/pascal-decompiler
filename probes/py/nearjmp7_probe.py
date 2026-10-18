"""Probe 7.01 `near ptr` on conditional jumps (jcc).

`jmp near ptr` forces E9 (nearjmp6). Check the jcc form the
same way before wiring it: `jne near ptr L` in short range must
keep the 0F 85 xx xx near encoding.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearjmp7_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program NJ7;
label L1;
var W: Word;
begin
  asm
    cmp word ptr [W], 0
    jne near ptr L1
  end;
  W := 1;
  L1: W := 2;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NJ7": SRC})
    if "NJ7.EXE" not in out:
        log = out.get("NJ7.LOG", b"").decode("latin1")
        print("FAILED", log)
        # Recorded negative result: `jne near ptr` is rejected
        # with Error 155; only the unconditioned `jmp near ptr`
        # form exists.
        assert "Error 155" in log, "unexpected rejection"
        print("(expected: Error 155, `jne near ptr` is invalid)")
        raise SystemExit(0)
    mz = parse_mz(out["NJ7.EXE"])
    lo, hi = main_segment(mz)
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
