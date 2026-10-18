"""Probe cross-asm-block Pascal label jumps (main-emitter db relief).

LP2: two `asm` statements in one procedure with a Pascal label on a
standalone line before the second block. A short `jne L` forward, a
short `jne L` backward, and a near (E9) `jmp L` forward (>127, so no
shortening) cross the block boundary. Questions: (1) does TPC accept
BASM jumps to a Pascal label labelling an `asm` statement at all;
(2) are all three encodings byte-exact (short stays short, near
stays near with the exact displacement)?

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/label_xblock_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

LP2 = """unit LP2;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label Fwd, Back, Far;
begin
  W := 5;
  asm
    cmp W, 10
    jne Fwd
    cmp W, 20
    jne Back
  end;
  W := W + 1;
Back:
  asm
    cmp W, 30
    jne Far
  end;
  W := W + 2;
  asm
    jmp Far
  end;
  W := W + 3;
Far:
  asm
    mov ax, W
  end;
  W := W + 4;
Fwd:
  asm
    mov bx, W
  end;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LP2": LP2})
    if "LP2.TPU" not in out:
        print("FAILED", out.get("LP2.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["LP2.TPU"]).blocks:
            print("LP2 block", len(block.code), block.code.hex(" "))
