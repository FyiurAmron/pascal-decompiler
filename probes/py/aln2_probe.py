"""Probe: string local after an odd byte (TPC 7.01).

`var B: Byte; S: string` decides whether strings align
hi-even (pad before S, S at [3..258]) or place densely
(S at [2..257], hi odd): the variable model names only
what TPC reproduces exactly.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit ALNU2;
interface
procedure PB;
implementation
procedure PB;
var B: Byte; S: string;
begin B := 1; S := 'q'; end;
end.
"""
PROG = """program ALNP2;
uses ALNU2;
begin
  PB;
end.
"""
out = dosbox.compile_all("7.01", {"ALNU2": UNIT, "ALNP2": PROG},
                         timeout=600)
for k in ("ALNU2.TPU", "ALNP2.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
