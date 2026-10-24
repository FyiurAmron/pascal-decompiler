"""Probe 7.01: which spelling stores `mov [lo], C ; mov word ptr [hi], 0`?

Context: OTCHLAN 0D57:481B and 494C hold `mov word ptr [0C4h], 0CD3Bh ;
mov word ptr [0C6h], 0` (System.RandSeed, a LongInt). The unit render
spells it `G00C4[0] := -12997; G00C4[1] := 0;` over an Integer array
absolute RandSeed, and the second store compiles to `xor ax, ax ;
mov [0C6h], ax` (one byte short). Hypothesis: the source was the LongInt
assignment `RandSeed := 52539`, which stores both halves as immediates.
Cases:
  RSLNG  RandSeed := 52539;
  RSARR  A[0] := -12997; A[1] := 0;   (A: array[0..1] of Integer absolute RandSeed)
  RSWRD  W[0] := 52539; W[1] := 0;    (W: array[0..1] of Word absolute RandSeed)
  RSCST  LongInt(A) := 52539;         (a variable typecast over the array view)
For each build prints the main block's first instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/randseed_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "RSLNG": "RandSeed := 52539;",
    "RSARR": "A[0] := -12997; A[1] := 0;",
    "RSWRD": "W[0] := 52539; W[1] := 0;",
    "RSCST": "LongInt(A) := 52539;",
}

TEMPLATE = """program %s;
var A: array[0..1] of Integer absolute RandSeed;
    W: array[0..1] of Word absolute RandSeed;
begin
  %s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        print(name)
        for i in disassemble(seg[mz.ip:mz.ip + 40], mz.ip, set())[:8]:
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
