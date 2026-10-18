"""Probes for text Read/ReadLn codegen (item 4 family).

RD1: `Read(T, S)` with a Text file and a `string` variable.
RD2: `ReadLn(T, S)` with the same pair.
RD3: `Read(T, C)` with a Char variable (arm probe).

Game evidence (BOMBKI 0F5D ~0224h): file push, string push,
`mov ax, 0FFh; push ax`, then two helper calls plus io_check -
the 0FFh mirrors the string-assignment maxlen, suggesting the
string-read helpers (game System 06C6h/059Dh).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/read_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

RD = """unit RD;
interface
procedure P; far;
implementation
var T: Text; S: string; C: Char;
procedure P;
begin
  Read(T, S);
  ReadLn(T, S);
  Read(T, C);
  ReadLn(S);
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"RD": RD})
    if "RD.TPU" not in out:
        print("FAILED", out.get("RD.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["RD.TPU"]).blocks:
            print("RD block", len(block.code), block.code.hex(" "))
