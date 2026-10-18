"""Probe label-declaration cost and dangling-label safety (main db relief).

DEC: 50 declared Pascal labels + one near-limit asm statement. If
  declaration-part labels counted toward Error 124, this shape would
  be the canary. Expect clean compile.
DANGL: a declared-but-never-defined... no - a DEFINED-but-never-used
  label (`Lone:` before a statement, no jump references it). If TPC
  rejects unused labels, every Pascal def needs a live ref (the
  design guarantees one, but revert paths must then drop the def).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/label_decl_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

NAMES = [f"L{i:04X}" for i in range(0x1000, 0x1000 + 50)]
DECL = [""]
for _pos, _n in enumerate(NAMES):
    _piece = _n + ("" if _pos == len(NAMES) - 1 else ",")
    if len(DECL[-1]) + 1 + len(_piece) > 95:
        DECL.append("  " + _piece)
    else:
        DECL[-1] += (" " if DECL[-1] else "  ") + _piece
LABELS = "\n".join(DECL)
USES = "\n".join(f"  {n}:" for n in [f"L{i:04X}" for i in range(0x1000, 0x1000 + 50)][1:])
DEC = f"""unit DEC;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label {LABELS};
begin
  asm
    mov ax, W
    mov bx, ax
    mov cx, bx
    mov dx, cx
  end;
{USES}
  W := 1;
end;
end.
"""

DANGL = """unit DANGL;
interface
procedure P; far;
implementation
var W: Word;
procedure P;
label Used, Lone;
begin
  asm
    cmp W, 1
    jne Used
  end;
  W := 2;
Used:
  W := 3;
Lone:
  W := 4;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"DEC": DEC, "DANGL": DANGL})
    for name in ("DEC", "DANGL"):
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "Error" in l]
            print(name, "FAILED:", err[:3])
        else:
            for block in parse_tpu(out[name + ".TPU"]).blocks:
                print(name, "block", len(block.code), block.code.hex(" "))
