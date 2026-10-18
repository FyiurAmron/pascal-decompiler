"""Probe sources for string-equality polarity and if codegen (item 4 family).

EQB: `if S = 'MODE' then G := 1` vs `if S <> 'MODE' then G := 2` in far
unit procedures. Their TPU code blocks are the byte proof of polarity:
`=` compiles to the compare setup plus JNE over the body, `<>` to JE
over the body. Bodies shown are word-const stores (6 bytes); BOMBKI
span16 bodies hold far calls, stores, and jumps instead, so
if-structuring with branch targets is still open.

Measured on BOMBKI: 139 jne (=) to 21 je (<>); all 68 span16 compare
sites jump inside span16.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/eqpolar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

EQB = """unit EQB;
interface
procedure PEQ; far;
procedure PNE; far;
implementation
var S: string; G: Integer;
procedure PEQ;
begin
  if S = 'MODE' then G := 1;
end;
procedure PNE;
begin
  if S <> 'MODE' then G := 2;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"EQB": EQB})
    if "EQB.TPU" not in out:
        print("FAILED", out.get("EQB.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["EQB.TPU"]).blocks:
            print("block", len(block.code), block.code.hex(" "))
