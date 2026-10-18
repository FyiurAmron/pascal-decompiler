"""Probe folded-statement codegen for long guest-unit lines (129D).

129D's mixed WriteLn statements exceed the 120-column source cap
once the host-qualified `TPD1BC4.Globals.` prefix names their
variables (up to 128 chars; TPC rejects past 127 with Error 11).
FLD: the same `WriteLn(Integer, String, Integer)` statement on one
line versus folded after an argument comma. Expect identical code:
Pascal statements are whitespace-insensitive, but the fold shape
needs its byte proof before the emitter may use it.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/fold_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

FLD = """unit FLD;
interface
procedure P1; far;
procedure P2; far;
implementation
var T: Text; L1, L2: Integer;
procedure P1;
begin
  WriteLn('TRENUJESZ SILE I MASZ ', L1, ' SILY I ZOSTALO CI ', L2, ' RAZY');
end;
procedure P2;
begin
  WriteLn('TRENUJESZ SILE I MASZ ', L1,
    ' SILY I ZOSTALO CI ', L2, ' RAZY');
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"FLD": FLD})
    if "FLD.TPU" not in out:
        print("FAILED", out.get("FLD.LOG", b"").decode("latin1"))
    else:
        blocks = parse_tpu(out["FLD.TPU"]).blocks
        for block in blocks:
            print("FLD block", len(block.code), block.code.hex(" "))
        print("identical:", blocks[0].code == blocks[1].code)
