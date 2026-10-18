"""Probe word-copy and forward-goto codegen for the 0F5D unit emitter.

WC: `G1 := G2` (Word) and `I1 := I2` (Integer) must both compile to
    `mov ax, [src]` (A1) + `mov [dst], ax` (A3) with no extra bytes.
GO: `if S <> 'lit' then goto Far` over a ~200-byte gap must compile
    to JE-short over a NEAR (E9) jmp, matching the 8 game goto sites
    (all 143..311 bytes out, so E9 is forced if TPC ever shortens).
    A second close goto checks whether TPC shortens near gotos that fit.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/wordcopy_goto_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

WC = """unit WC;
interface
procedure P; far;
implementation
var G1, G2: Word; I1, I2: Integer;
procedure P;
begin
  G1 := G2;
  I1 := I2;
end;
end.
"""

GO = """unit GO;
interface
procedure P; far;
implementation
var S: string; T: Text; G: Integer;
procedure P;
label Far, Near;
begin
  if S <> 'no-such-mode-value-xyz' then goto Far;
  WriteLn(T, 'filler-one-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
  WriteLn(T, 'filler-two-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
  WriteLn(T, 'filler-three-cccccccccccccccccccccccccccccc');
  WriteLn(T, 'filler-four-dddddddddddddddddddddddddddddddd');
  WriteLn(T, 'filler-five-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee');
Far:
  G := 1;
  if S <> 'q' then goto Near;
  G := 2;
Near:
  G := 3;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"WC": WC, "GO": GO})
    for name in ("WC", "GO"):
        if name + ".TPU" not in out:
            print("FAILED", out.get(name + ".LOG", b"").decode("latin1"))
            continue
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print(name, "block", len(block.code), block.code.hex(" "))
