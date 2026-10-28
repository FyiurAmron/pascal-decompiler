"""Probe: Copy index/count pushed-word spellings.

X1 pins the three word_push_arg forms the Copy chains
use: a frame-local word (`Copy(S, K, 3)` pushes
`[bp-202h]`), a `Length(S)` byte load with widening
(`Copy(S, 1, Length(S))`), and a decremented Length
(`Copy(S, 2, Length(S) - 1)` lowers to `dec ax`).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "X1": ("program X1;\n"
           "procedure P(S: string); far;\n"
           "var D: string;\n"
           "var K: Word;\n"
           "begin\n"
           "  K := 2;\n"
           "  D := Copy(S, K, 3);\n"
           "  D := Copy(S, 1, Length(S));\n"
           "  D := Copy(S, 2, Length(S) - 1);\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        print("=" * 25, name, [k for k in out if k.startswith(name)], flush=True)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("LOG:", log[:300], flush=True)
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        count = 0
        for n, insn in enumerate(ins):
            if insn.text == "push bp":
                count += 1
            if count == 2:
                print("  %04X %-14s %s" % (
                    insn.addr, insn.raw.hex(" "), insn.text), flush=True)
            if count == 2 and insn.mnemonic == "retf" and n > 10:
                break
