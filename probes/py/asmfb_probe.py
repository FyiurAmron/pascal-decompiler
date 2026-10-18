"""Probe: far+assembler procedures reproduce manual bytes exactly.

The gradual-unit fallback emits unconverted spans as
`procedure P(params); far; assembler;` with the original
frame, check, body, and retf-N spelled manually. This must
prove TPC 7.01 adds NOTHING (no frame, no StackCheck call,
no epilogue) and accepts `retf N` plus ordinary far
directives in BASM - for interface (implicit-far) and
private (explicit-far) procedures alike.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit ASMFB;
interface
procedure PPub(A: Word);
implementation
procedure PPub(A: Word); assembler;
asm
  push bp
  mov bp, sp
  mov ax, [bp + 6]
  pop bp
  retf 2
end;
procedure PPriv(A: Word); far; assembler;
asm
  push bp
  mov bp, sp
  mov ax, [bp + 6]
  pop bp
  retf 2
end;
begin
end.
"""
PROG = """program ASMFB2;
uses ASMFB;
begin
  PPub(1);
end.
"""
out = dosbox.compile_all("7.01", {"ASMFB": UNIT, "ASMFB2": PROG},
                         timeout=600)
for k in ("ASMFB.TPU", "ASMFB2.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
