"""Unchecked file-open codegen (OTCHLAN Crt init battery).

Game 1B4C opens app Texts via the open cores with no
trailing io_check call (`mov di,F; push ds/di; call open`
and nothing after - Crt-style unchecked I/O). Battery:
Reset/Rewrite under {$I-} in a far context.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "J1": "program J1;{$I-}\nvar F: Text;\nprocedure G; far;\nbegin\n  Rewrite(F);\n  Reset(F);\nend;\nbegin\n  G;\nend.\n",
    "J2": "program J2;{$I-}\nprocedure G; far;\nvar F: Text;\nbegin\n  Rewrite(F);\n  Reset(F);\nend;\nbegin\n  G;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
