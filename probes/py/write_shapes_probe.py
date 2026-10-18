"""Probes for general Write shapes (TODO item 4, general Write family).

W6: `WriteLn(T, L)` with an Integer variable - the bare-long form
(66 game sites). Expect file + long-group + terminator + io, no
closer, no string: the Ln tail without any literal.

W7: `Write(T, 'aa', 'bb')` - two true strings (not length-1 chars).
Expect file + str + str + closer + io.

W8: `Write(T, S)` with a `string` variable - data-segment string
pointer (push ds) instead of a code literal (push cs). Expect the
str group with a ds push; game has 1 such site.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/write_shapes_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

W678 = """unit W678;
interface
procedure P; far;
implementation
var T: Text; L: Integer; S: string;
procedure P;
begin
  WriteLn(T, L);
  Write(T, 'aa', 'bb');
  Write(T, S);
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"W678": W678})
    if "W678.TPU" not in out:
        print("FAILED", out.get("W678.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["W678.TPU"]).blocks:
            print("W678 block", len(block.code), block.code.hex(" "))
