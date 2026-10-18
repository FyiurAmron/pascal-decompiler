"""CBW-byte Write value codegen (BOMBKI demand 0789 x15).

Game BOMBKI widens array bytes via `mov al, [mem]; cbw;
cwd; push dx; push ax` for text_write_long. Battery:
`Write(F, X)` over Byte/ShortInt scalars and array
elements, default and explicit widths - compiled under
both toolchains to test the TODO item 4 claim that the
cbw site regenerates under neither.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program CBW;",
    "var F: Text;",
    "var B: Byte; S: ShortInt;",
    "var BA: array[0..4] of Byte; SA: array[0..4] of ShortInt;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  Write(F, B);",
    "  Write(F, S);",
    "  Write(F, BA[1]);",
    "  Write(F, SA[1]);",
    "  Write(F, S:10);",
    "  Write(F, BA[2]:10);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        out = dosbox.compile_all(ver, {"CBW": SRC}, timeout=240)
        print("=" * 20, ver)
        if "CBW.EXE" not in out:
            log = out.get("CBW.LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out["CBW.EXE"])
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
