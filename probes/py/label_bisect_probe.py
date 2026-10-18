"""Bisect LP2's Error 155: which forward-label shapes fail in BASM.

V1: jne forward over ONE asm block to a label on a later asm block.
V2: jne forward to a label on a later Pascal statement (baseline).
V3: short jmp (EB) forward to a label on a later asm block.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/label_bisect_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

TMPL = """unit %s;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label Tgt;
begin
%s
end;
end.
"""

V1 = """  asm
    cmp W, 1
    jne Tgt
  end;
  asm
    mov ax, W
  end;
Tgt:
  asm
    mov bx, W
  end;"""

V2 = """  asm
    cmp W, 1
    jne Tgt
  end;
  asm
    mov ax, W
  end;
  W := 7;
Tgt:
  W := 8;"""

V3 = """  asm
    jmp Tgt
  end;
  asm
    mov ax, W
  end;
Tgt:
  asm
    mov bx, W
  end;"""

if __name__ == "__main__":
    srcs = {"V1": TMPL % ("V1", V1), "V2": TMPL % ("V2", V2),
            "V3": TMPL % ("V3", V3)}
    out = dosbox.compile_all("7.01", srcs)
    for name in ("V1", "V2", "V3"):
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "Error" in l]
            print(name, "FAILED:", err[:2])
        else:
            for block in parse_tpu(out[name + ".TPU"]).blocks:
                print(name, "block", len(block.code), block.code.hex(" "))
