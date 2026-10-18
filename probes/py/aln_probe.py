"""Probe: byte-array local start alignment (TPC 7.01).

A `var X: Byte` followed by an even byte array decides
whether arrays align their start even (pad before) or
place densely (array type rounding only): sub-sp total
plus both addresses distinguish unambiguously.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
UNIT = """unit ALNU;
interface
type A10 = array[0..9] of Byte;
procedure PA;
implementation
procedure PA;
var X: Byte; A: A10;
begin X := 1; A[0] := 2; end;
end.
"""
PROG = """program ALNP;
uses ALNU;
begin
  PA;
end.
"""
out = dosbox.compile_all("7.01", {"ALNU": UNIT, "ALNP": PROG},
                         timeout=600)
for k in ("ALNU.TPU", "ALNP.EXE"):
    if out.get(k):
        Path(f"build/tmp/{k}").write_bytes(out[k])
        print(k, "saved", len(out[k]))
    else:
        print(k, "MISSING")
