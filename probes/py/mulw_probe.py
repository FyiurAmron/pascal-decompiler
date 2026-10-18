"""Multiply value codegen for Write (BOMBKI 0789 residue).

Game carries `mov ax,000Ah ; mul [0070h]` (imm times
mem) and `mov ax,[7C] ; cwd ; mov cx,000A ; imul cx`
(mem times reg). Battery under 7.01: const-left,
const-right, and mem-times-mem products - which
lowerings TPC picks for each, byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MULW;",
    "var F: Text;",
    "var G, H, I: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 7;",
    "  H := 6;",
    "  I := 5;",
    "  Write(F, 10 * G);",
    "  Write(F, G * 10);",
    "  Write(F, H * I);",
    "  Write(F, G * H * 2);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"MULW": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MULW.EXE" not in out:
        log = out.get("MULW.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MULW.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 7):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
