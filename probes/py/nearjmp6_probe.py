"""Probe 7.01 `near ptr` jump overrides, byte level.

`jmp near ptr L` compiled (contesting the log's rejection
claim). Print the bytes for a short-range and a long-range
target, plus jcc/goto controls, to see whether the override
really forces E9/0F8x where the plain form shortens.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearjmp6_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program NJ6;
label L1, L2;
var W: Word; I: Integer;
begin
  if W = 0 then begin
    asm
      jmp near ptr L1
    end;
  end;
  W := 1;
  L1: W := 2;
  for I := 1 to 200 do W := W + I;
  L2: W := 3;
  asm
    jmp near ptr L2
  end;
  W := 4;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NJ6": SRC})
    if "NJ6.EXE" not in out:
        print("FAILED", out.get("NJ6.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["NJ6.EXE"])
    lo, hi = main_segment(mz)
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
