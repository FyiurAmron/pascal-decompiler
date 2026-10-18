"""User LongInt function arg passing vs long_mul core.

Open question: the lmul Write group gates on the long_mul
core, whose args arrive in registers (ax,dx,cx,bx with no
pushes). If a user `function (LongInt, LongInt): LongInt`
takes stack args, the core shape is operator-special
(register convention for the multiply core) and the gate
is correct as-is; if registers too, it must generalize.
Battery (7.01).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program SIGMUL;",
    "var A, B, C: LongInt;",
    "function M(X, Y: LongInt): LongInt;",
    "begin",
    "  M := X + Y;",
    "end;",
    "begin",
    "  A := 100000;",
    "  B := 200000;",
    "  C := M(A, B);",
    "  C := A * B;",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"SIGMUL": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "SIGMUL.EXE" not in out:
        log = out.get("SIGMUL.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["SIGMUL.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("call", "lcall"):
            ctx = ins[max(0, n - 10):n + 4]
            print("  ----")
            for c in ctx:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
