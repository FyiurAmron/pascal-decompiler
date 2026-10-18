"""Probe Pascal labels inside `assembler;` procedures (main db relief).

ASM: an `assembler;` procedure with a declared Pascal label, a BASM
jump to it, and the label prefixing a later instruction. If TPC
rejects labels in assembler procedures, cross-block jumps there
stay db permanently.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/label_asmproc_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

ASM = """unit ASM;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label Tgt;
assembler;
asm
  cmp W, 1
  jne Tgt
  mov ax, 7
Tgt:
  mov bx, ax
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ASM": ASM})
    if "ASM.TPU" not in out:
        log = out.get("ASM.LOG", b"").decode("latin1")
        err = [l for l in log.splitlines() if "Error" in l]
        print("ASM FAILED:", err[:3])
    else:
        for block in parse_tpu(out["ASM.TPU"]).blocks:
            print("ASM block", len(block.code), block.code.hex(" "))
