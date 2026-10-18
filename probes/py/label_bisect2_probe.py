"""Bisect LP2 further: two forward refs to one label (W1) vs one (W2)."""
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
label Far;
begin
%s
end;
end.
"""

W1 = """  asm
    cmp W, 30
    jne Far
  end;
  W := 2;
  asm
    jmp Far
  end;
  W := 3;
Far:
  asm
    mov ax, W
  end;"""

W2 = """  asm
    cmp W, 30
    jne Far
  end;
  W := 2;
  W := 3;
Far:
  asm
    mov ax, W
  end;"""

if __name__ == "__main__":
    srcs = {"W1": TMPL % ("W1", W1), "W2": TMPL % ("W2", W2)}
    out = dosbox.compile_all("7.01", srcs)
    for name in ("W1", "W2"):
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "Error" in l]
            print(name, "FAILED:", err[:2])
        else:
            for block in parse_tpu(out[name + ".TPU"]).blocks:
                print(name, "block", len(block.code), block.code.hex(" "))
