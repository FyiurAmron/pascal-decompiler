"""LongInt constant assignment lowering (58A8 carve join).

Game OTCHLAN 0x288C: `mov [58A8],1000 ; mov [58AA],0` -
a joined LongInt pair needs `L := const` to render or
the two word-const lines regress when the carver joins
the halves. Battery: small positive, negative, and
above-64K constants - one mov-pair shape for all?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program LCONST;",
    "var L, M, N: LongInt;",
    "begin",
    "  L := 1000;",
    "  M := -1;",
    "  N := 100000;",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"LCONST": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "LCONST.EXE" not in out:
        log = out.get("LCONST.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["LCONST.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for c in ins:
        print("  %04X %-14s %s" % (
            c.addr, c.raw.hex(" "), c.text))
