"""Non-empty Insert codegen (BOMBKI 0900 residue).

Game carries a string record, dest string, maxlen FF,
then str_insert - the putative source
`Insert('JA', S, 255)`. Battery: const and variable
sources - exact helper shape, byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program INSNEXT;",
    "var S, T: string;",
    "begin",
    "  S := 'hello world';",
    "  T := 'JA';",
    "  Insert('JA', S, 255);",
    "  Insert(T, S, 255);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"INSNEXT": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "INSNEXT.EXE" not in out:
        log = out.get("INSNEXT.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["INSNEXT.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 9):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push cs" in txt or "push ds" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
