"""Probe sources for if-statement codegen over string compares (item 4 family).

IFB: `if S = 'MODE'` with a WriteLn body, a word-store body, and a
compound (WriteLn plus store) body. TPU blocks prove the body is a
byte-transparent concatenation after JNE: 28-byte WriteLn alone
(JNE +1Ch), 6-byte store alone (JNE +06), both back to back
(JNE +22h).

IFG: `if S = 'MODE' then goto Done` (JNE over a short JMP) and
if-else (JNE over then-body plus over-else JMP). Both TPU blocks are
the byte proof for goto-out bodies and else branches.

BOMBKI span16 census (68 sites, all jumping inside the span, flat with
no nesting): 27 store-only bodies, 14 WriteLn bodies, 14 goto-only
bodies, 12 far-call bodies, 1 complex body with a word compare.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ifbody_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

IFB = """unit IFB;
interface
procedure P1; far;
procedure P2; far;
procedure P3; far;
implementation
var S: string; T: Text; G: Integer;
procedure P1;
begin
  if S = 'MODE' then WriteLn(T, 'Hi there');
end;
procedure P2;
begin
  if S = 'MODE' then G := 7;
end;
procedure P3;
begin
  if S = 'MODE' then
  begin
    WriteLn(T, 'Hi there');
    G := 7;
  end;
end;
end.
"""

IFG = """unit IFG;
interface
procedure P1; far;
procedure P2; far;
implementation
var S: string; G: Integer;
procedure P1;
label Done;
begin
  if S = 'MODE' then goto Done;
  G := 1;
Done:
  G := 2;
end;
procedure P2;
begin
  if S = 'MODE' then G := 1 else G := 2;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"IFB": IFB, "IFG": IFG})
    for name in ("IFB", "IFG"):
        if name + ".TPU" not in out:
            print(name, "FAILED", out.get(name + ".LOG", b"").decode("latin1"))
            continue
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print(name, "block", len(block.code), block.code.hex(" "))
