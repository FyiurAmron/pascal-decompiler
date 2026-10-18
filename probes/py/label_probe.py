"""Probe BASM -> Pascal label jumps (cross-run jump fix).

LP: a procedure with a declared Pascal label on a statement and a
`jmp L1` inside a later BASM block. Questions: (1) does TPC accept
a BASM jump to a Pascal-declared label at all; (2) is the encoding
a plain E9 rel16 with the exact displacement (byte-exact rebuild)?

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/label_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

LP = """unit LPU;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label L1;
begin
  W := 1;
L1:
  W := W + 1;
  asm
    jmp L1
  end;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LPU": LP})
    if "LPU.TPU" not in out:
        print("FAILED", out.get("LPU.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["LPU.TPU"]).blocks:
            print("LPU block", len(block.code), block.code.hex(" "))
