"""LongInt-cast assign under 7.0 vs 7.01 (129D 1347 battery).

LW2a: `G := G - LongInt(Random(3)) - 3` with G Integer under
7.0 - 7.01 produces nothing; does 7.0 emit the xor-dx-dx /
cwd / sub / sbb threading of game site 1347?
LW2b: same under 7.01 (re-confirm).
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "LW2": "program LW2;\nvar G: Integer;\nbegin\n  G := G - LongInt(Random(3)) - 3;\nend.\n",
}

def dump(tag, out, name):
    print("=" * 20, tag, name)
    if name + ".EXE" not in out:
        log = out.get(name + ".LOG", b"").decode("latin1")
        print("NOFILE", [l for l in log.splitlines() if l.strip()][:3])
        return
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    for i in allins:
        if not i.reloc and i.mnemonic in ("mov", "cwd", "cbw", "xor", "sub", "sbb", "push", "pop"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("---")

if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        try:
            out = dosbox.compile_all(ver, CANDS)
        except Exception as e:
            print("=" * 20, ver, "HARNESS-EXC %r" % e)
            continue
        dump(ver, out, "LW2")
