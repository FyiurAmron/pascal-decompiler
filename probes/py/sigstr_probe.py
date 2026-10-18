"""Same-signature user function vs str_eq helper setup.

Open question: str_eq_cmp assumes the string-argument
marshalling (`mov di, S ; push ds ; push di ;
mov di, lit ; push cs ; push di ; call`) belongs to the
equality helper. If a user `function (string, string):
Boolean` marshals identically (modulo the call itself
and the Boolean-vs-flags result test), the setup is a
signature shape and must generalize; the parked 09D7
analyses then transfer to user string calls too.
Battery (7.01): near and far user functions against
the helper form.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program SIGSTR;",
    "var S: string;",
    "label L;",
    "function EN(A, B: string): Boolean;",
    "begin",
    "  EN := A = B;",
    "end;",
    "function EF(A, B: string): Boolean; far;",
    "begin",
    "  EF := A = B;",
    "end;",
    "begin",
    "  S := 'ABCDEF';",
    "  if S = 'XYZ' then goto L;",
    "  if EN(S, 'XYZ') then goto L;",
    "  if EF(S, 'XYZ') then goto L;",
    "L:",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"SIGSTR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "SIGSTR.EXE" not in out:
        log = out.get("SIGSTR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["SIGSTR.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("call", "lcall"):
            ctx = ins[max(0, n - 8):n + 8]
            print("  ----")
            for c in ctx:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
