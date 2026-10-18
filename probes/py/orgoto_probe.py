"""Probe 7.01 or-of-gotos threading and case-else lowering.

ORFAR compiles `if (A = 1) or (B = 2) then goto LJ` with a
far join: do `or` rungs share one transfer to the goto, or
does each rung carry its own? The BOMBKI 0F5D guards pair
each rung with its own E9 transfer - if TPC threads
or-of-gotos that way, folding guard pairs into one
`or`-header plus a single goto regenerates identically.

CASE1 compiles `case W of 0: <big> else <single> end`: does
a one-arm case with else lower like if/else (skip straight
to the else body), or does any arm thread through a tail
transfer? Relevant to shapes whose skip lands on a
transfer.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/orgoto_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join(f"  W := W + {100 + i};" for i in range(30))

CANDS = {
    "ORFAR": """program ORFAR;
label LJ;
var A, B, W: Word;
begin
  if (A = 1) or (B = 2) then goto LJ;
%s
LJ:
  W := W + 1;
end.
""" % BIG,
    "CASE1": """program CASE1;
var W, G: Word;
begin
  case W of
    0: begin
%s
    end;
  else
    G := 0;
  end;
  W := W + 1;
end.
""" % BIG,
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if (i.mnemonic == "cmp" and not i.reloc) or \
                    (i.mnemonic in ("je", "jne", "jmp") and not i.reloc):
                for c in allins[max(0, n - 1):n + 3]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
