"""Bare ReadLn(file) codegen (BOMBKI 059D residue).

Game carries `mov di,file ; push ds ; push di ;
call ReadLn-term ; call IOResult` with no string arm -
the putative source `ReadLn(F)`. Battery: bare plus a
string control - exact bytes, both.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program RDBARE;",
    "var F: Text;",
    "var S: string;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  WriteLn(F, 'hi');",
    "  ReadLn(F);",
    "  ReadLn(F, S);",
    "  Read(F, S);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"RDBARE": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "RDBARE.EXE" not in out:
        log = out.get("RDBARE.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["RDBARE.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 6):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push di" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
