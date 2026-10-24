"""Probe 7.01: do main-block literals pool like a procedure's, dead ones too?

Context: the records ahead of a program's main entry are the main
block's own literal pool. When some of them are named only by raw asm
(`mov di, <off>`), the decompiler leaves them as `db` lines in a piece
ahead of the main block, and TPC pools the main block's live literals
after that piece, so the run comes out in a different order.
Hypothesis: dead `if False then Write('..')` statements at the head of
the main block pool in source order right before the main entry, ahead
of the live literals, and a later live use reuses the pooled copy.
Cases:
  MPCTL  main: Write('bb'); Write('aa');                  (control)
  MPDED  main: if False then Write('aa'); Write('bb'); Write('aa');
  MPPRC  procedure P with a literal, then the MPDED main block
For each build prints the main segment bytes up to the main entry
(the first `55 89 E5` is P's frame, the main entry has no frame and
starts after the last pooled record).
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/mainpool_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment

MAIN_DEAD = """  if False then Write('aa');
  Write('bb');
  Write('aa');"""

CASES = {
    "MPCTL": ("", "  Write('bb');\n  Write('aa');"),
    "MPDED": ("", MAIN_DEAD),
    "MPPRC": ("procedure P;\nbegin\n  Write('pp');\nend;\n", MAIN_DEAD),
}

TEMPLATE = """program %s;
{$S-}
%sbegin
%s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, procs, body)
            for n, (procs, body) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        entry = "%04X" % mz.ip
        order = sorted((seg.find(b"\x02" + t), t.decode())
                       for t in (b"aa", b"bb", b"pp")
                       if seg.find(b"\x02" + t) >= 0)
        print("%s records %s entry %s" % (name, order, entry))
        print("    ", seg[:0x20].hex(" "))
