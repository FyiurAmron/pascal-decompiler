"""Same-signature user function vs Random helper lowering.

Open question: the random_limit fingerprint gates in
random_call/random_add/sub_call, long_random_assign,
long_sub_random_assign (_stashed_random) and the randsub
Write group assume their shapes belong to Random. If a
user `function (Word): Word` lowers identically (modulo
the call transfer itself), the shapes are signature
shapes and must generalize; if not, the difference
needs its own reason. Battery (7.01): far and near
user functions against the same statements.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program SIGRAND;",
    "var G, I: Integer;",
    "var B: Byte;",
    "function FN(X: Word): Word;",
    "begin",
    "  FN := X div 2;",
    "end;",
    "function FF(X: Word): Word; far;",
    "begin",
    "  FF := X div 2;",
    "end;",
    "begin",
    "  G := 70;",
    "  I := 1000;",
    "  B := 7;",
    "  Randomize;",
    "  I := I + FF(G * 2);",
    "  I := I + FN(G * 2);",
    "  I := I + Random(G * 2);",
    "  I := I - 250 + FF(50) - 5 * ShortInt(B);",
    "  I := I - 250 + Random(50) - 5 * ShortInt(B);",
    "  I := FF(100);",
    "  I := Random(100);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"SIGRAND": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "SIGRAND.EXE" not in out:
        log = out.get("SIGRAND.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["SIGRAND.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("call", "lcall"):
            ctx = ins[max(0, n - 12):n + 6]
            print("  ----")
            for c in ctx:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
