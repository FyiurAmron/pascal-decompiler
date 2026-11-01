"""As-written probe for docs/visions/vision_numifcopy.md.

Compiles the vision (two numeric ifs with direct-mem
imm stores plus an accumulator-form word copy) under
7.01 and 7.0 and dumps the main body. Decides the
83-form cmp lowering, the jne/jle skip threading, and
the global word-copy mov forms (A1/A3 vs 8B/89)
against the game (0x37C2..0x37DF).

Outcome: W1 as-written reproduces all three sites
byte-identically under both 7.01 and 7.0 (`83 3E;
jne`, `83 3E; jle`, `A1; A3`): the compiler emits
the accumulator forms directly.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests
     python3 probes/py/numifcopy_probe.py [W1]
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

W1 = """program W1;

var
  A: Integer;
  B: Word;
  C, D: Word;

begin
  if A = 1 then B := 50;
  if A > 1 then B := 200;
  C := D;
end.
"""

CANDS = {"W1": W1}


def dump(exe, tag):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    print("=" * 20, tag, "main size", len(seg))
    for ins in disassemble(seg, 0, set()):
        print("  %04X %-24s %s" % (ins.addr, ins.raw.hex(" "),
                                   ins.text))


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for ver in ("7.01", "7.0"):
        names = [n for n in CANDS if only is None or n == only]
        out = dosbox.compile_all(ver, {n: CANDS[n] for n in names})
        for name in names:
            if name + ".EXE" not in out:
                log = out.get(name + ".LOG", b"").decode("latin1")
                print("=" * 20, ver, name, "COMPILE-FAIL",
                      [l for l in log.splitlines() if "rror" in l][:3])
                continue
            dump(out[name + ".EXE"], ver + "/" + name)
