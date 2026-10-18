"""Probe sources for multi-argument Write codegen (item 4 family).

W0/W1/W2: `Write(T, L:0, '%')`, `Write(T, L, '%')`, `Write(T, L:0,
'%':0)` with a LongInt and a Char. All three compile byte-identically:
an omitted width emits the same default zero word as `:0`, and a
length-1 literal is a Char (`mov al, imm8`), not a string.

W3: `Write(T, L, '%.')` with a length-2 literal. Its TPU block is the
byte proof of the string arm inside a multi-argument Write.

W5: `Write(T, A, '%.', B, '>')` with Integer A/B (promoted with `cdq`,
unlike Word's `xor dx, dx`). Its TPU block is the byte proof of the
67-byte shape the `write_mixed_call` recognizer matches: file setup,
promoted long, Write-Long arm, literal, Write-Str arm, promoted long,
Write-Long arm, char, Write-Char arm, Write closer, IOResult.

W5P: the same statement in a program, used to verify the three new
helper bodies byte-identically in stock 7.01 output.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/width_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

W5 = """unit W5;
interface
procedure P; far;
implementation
var T: Text; A: Integer; B: Integer;
procedure P;
begin
  Write(T, A, '%.', B, '>');
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"W5": W5})
    if "W5.TPU" not in out:
        print("FAILED", out.get("W5.LOG", b"").decode("latin1"))
    else:
        for block in parse_tpu(out["W5.TPU"]).blocks:
            print("block", len(block.code), block.code.hex(" "))
