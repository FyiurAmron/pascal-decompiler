"""Probe boolean-OR vs empty-then codegen for 129D dispatch chains.

129D spans chain string compares as `cmp; JE->H` x7 plus a final
`cmp; JNE->T` (e.g. 20AD..2135/21A5). Two candidate sources emit
those bytes: (OR) `if (S='a') or ... then H-part` with TPC's
short-circuit threading, and (EMPTY) sequential `if S<>'x' then;`
empty bodies plus a final if. ORN/ORE test the OR with and without
an else branch; EMT tests whether TPC keeps or drops an empty
then (if dropped, EMPTY cannot explain the game bytes).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/bool_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

ORN = """unit ORN;
interface
procedure P; far;
implementation
var S: string; T: Text; G: Integer;
procedure P;
begin
  if (S = 'aa') or (S = 'bb') or (S = 'cc') then G := 1;
  WriteLn(T, 'after');
end;
end.
"""

ORE = """unit ORE;
interface
procedure P; far;
implementation
var S: string; T: Text; G: Integer;
procedure P;
begin
  if (S = 'aa') or (S = 'bb') or (S = 'cc') then G := 1 else G := 2;
  WriteLn(T, 'after');
end;
end.
"""

EMT = """unit EMT;
interface
procedure P; far;
implementation
var S: string; G: Integer;
procedure P;
begin
  if S <> 'aa' then ;
  if S <> 'bb' then ;
  if S = 'cc' then G := 1 else G := 2;
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ORN": ORN, "ORE": ORE, "EMT": EMT})
    for name in ("ORN", "ORE", "EMT"):
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "Error" in l]
            print(name, "FAILED:", err[:3])
        else:
            for block in parse_tpu(out[name + ".TPU"]).blocks:
                print(name, "block", len(block.code), block.code.hex(" "))
