"""Long-sub widening fuzz (129D 1347 battery, game has cwd).

F1: `G := LongInt(G) - LongInt(Random(3)) - 3`, G Integer (control).
F2: same, G Word.
F3: `G := G - LongInt(Random(3)) - 3`, G Word.
F4: via LongInt temp `L := LongInt(G) - LongInt(Random(3)) - 3; G := L;`.
F5: `G := G - LongInt(Random(3) + 3);` (cast around sum).
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "F1": "program F1;\nvar G: Integer;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend.\n",
    "F2": "program F2;\nvar G: Word;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend.\n",
    "F3": "program F3;\nvar G: Word;\nbegin\n  G := G - LongInt(Random(3)) - 3;\nend.\n",
    "F4": "program F4;\nvar G: Integer;\nvar L: LongInt;\nbegin\n  L := LongInt(G) - LongInt(Random(3)) - 3;\n  G := L;\nend.\n",
    "F5": "program F5;\nvar G: Integer;\nbegin\n  G := G - LongInt(Random(3) + 3);\nend.\n",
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
        if not i.reloc and i.mnemonic in ("mov", "cwd", "cbw", "xor", "sub", "sbb", "push", "pop", "add", "adc"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("---")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        dump("7.01", out, name)
