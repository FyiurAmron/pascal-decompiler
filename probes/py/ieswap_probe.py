"""Probe 7.01 swapped-branch if/else layout (falsification battery).

IESWAP compiles `if W <> 0 then <5-byte single> else <big
body>` (branches swapped versus the natural order): TPC lays
the then-branch first, so the single must sit at
fallthrough - the layout (not just the skip displacement)
discriminates it from guard-goto shapes, whose fallthrough
holds the transfer. IEBIG compiles the natural order
(`if W = 0 then <big> else <single>`) with a big then-block
and a labeled single entered from an earlier guard goto, to
verify nothing about a far outer referrer perturbs the
`75 37`-class skip.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ieswap_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join(f"  W := W + {100 + i};" for i in range(12))

CANDS = {
    "IESWAP": """program IESWAP;
label L1;
var W, G: Word;
begin
  if W <> 0 then goto L1;
  if W <> 0 then
    G := 0
  else begin
%s
  end;
L1:
  W := W + 1;
end.
""" % BIG,
    "IEBIG": """program IEBIG;
label L1;
var W, G: Word;
begin
  if G <> 0 then goto L1;
  if W = 0 then begin
%s
  end else begin
    G := 0;
  end;
L1:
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
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 5]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
