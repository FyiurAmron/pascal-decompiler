"""Probe: char-temp landing for assign and Insert-source shapes.

D1 pins the shape game 0D57:P63F9 sites A use: `D := S[K]`
into a sized local materializes the char through a
frame temp at the first string level with an insert-tail
assignback. D2 is the Insert-source control.
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    # D1: char temp as Insert source (drives shape-A landing directly)
    "D1": ("program D1;\n"
           "procedure P(S: string); far;\n"
           "var D: string[8];\n"
           "var K: Word;\n"
           "begin\n"
           "  K := 1;\n"
           "  D := S[K];\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
    # D2: char temp as Insert(S,D,idx) source arg
    "D2": ("program D2;\n"
           "procedure P(S: string); far;\n"
           "var D: string;\n"
           "var K: Word;\n"
           "begin\n"
           "  D := 'abc';\n"
           "  K := 2;\n"
           "  Insert(S[K], D, 2);\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 25, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        for n, insn in enumerate(ins):
            print("  %04X %-14s %s" % (
                insn.addr, insn.raw.hex(" "), insn.text))
            if n > 60:
                print("  ... (truncated)")
                break
