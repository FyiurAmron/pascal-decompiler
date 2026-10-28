"""Probe: threaded bare-append form (held-back game 0D57:63F9 shape C).

Context: OTCHLAN 0D57:P63F9 threads one destination across a
copy and a bare append core with no pushed source arm
(`Append(D, S)`-style threading inside an expression).
W1 shows the control (a plain self-append through the
armed form); W2 pins the threaded lowering a future chain
row would match: `D := D + S[K]` compiles the char operand
into a scratch temp, then a bare `call str_append` consumes
the pending stack slots with no arms of its own. Held back:
converting it rewrites the frame temps (see
docs/analysis-log.md 2026-10-28), so the rows stay out
until the placement rule lands.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "W1": ("program W1;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "var S: string;\n"
           "var K: Word;\n"
           "begin\n"
           "  S := 'abcdef';\n"
           "  K := 3;\n"
           "  D := S;\n"
           "  D := D + S[K];\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "W3": ("program W3;\n"
           "procedure P(S: string); far;\n"
           "var D: string;\n"
           "var T: string;\n"
           "var K: Word;\n"
           "begin\n"
           "  D := S;\n"
           "  K := 2;\n"
           "  while K < 4 do begin\n"
           "    T := S[K];\n"
           "    D := T;\n"
           "    D := D + T;\n"
           "    K := K + 1;\n"
           "  end;\n"
           "end;\n"
           "begin\n"
           "  P('gh');\n"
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
            if n > 110:
                print("  ... (truncated)")
                break
