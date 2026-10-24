"""Probe 7.01: a 1-based record array versus a 0-based one indexed `[I - 1]`.

Hypothesis: the `dec ax` the decompiler emits for `G[I - 1].F` is an
artefact of declaring the array 0-based. The original code folds the
lower bound into the displacement (`mov di, ax ; mov word ptr
[di + base - stride + field], N`), which is what `array[1..N]`
indexed by `G[I]` produces. Cases:
  A  array[0..9] of rec, G[I - 1].B := 2   (expect a dec ax)
  B  array[1..10] of rec, G[I].B := 2      (expect no dec ax)
Prints the main-segment instructions of each build.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/arrlo1_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HEAD = """program %s;
type R = record A, B, C: Word; S: string[8]; end;
var G: %s;
    I: Byte;
begin
  I := 3;
  %s := 2;
end.
"""

CASES = {
    "ARRA": ("array[0..9] of R", "G[I - 1].B"),
    "ARRB": ("array[1..10] of R", "G[I].B"),
}

if __name__ == "__main__":
    srcs = {n: HEAD % (n, t, e) for n, (t, e) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            print("FAILED", name, out.get(name + ".LOG", b"").decode("latin1"))
            raise SystemExit(1)
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name, CASES[name])
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
