"""Unit string-function result inside a concat (0D57:5A1A).

The game copies G15DA into a temp, calls the unit-local
string function P6912 with a Word argument, appends `;`,
and inserts back. Compile the same source as a unit and
check the call form: a hidden result arm, the user arg,
`push cs` plus a near call, and the append core.

UC2-UC4 test live-accumulator assignments (`D := D + ...`,
including value and var parameters). All copy the left
operand into a temp before the first append, so they do
not reproduce 5DCF's append-first chain; the row for that
shape stays out until a source form does.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu
CANDS = {
    "UC1": ("unit UC1;\n"
            "interface\n"
            "function F(X: Word): string;\n"
            "procedure P;\n"
            "var S, D: string;\n"
            "implementation\n"
            "function F(X: Word): string;\n"
            "begin\n"
            "  F := 'q';\n"
            "end;\n"
            "procedure P;\n"
            "begin\n"
            "  S := 's';\n"
            "  D := S + F(3) + ';';\n"
            "end;\n"
            "begin\n"
            "end.\n"),
    "UC2": ("unit UC2;\n"
            "interface\n"
            "procedure P(D: string; var E: string);\n"
            "implementation\n"
            "procedure P(D: string; var E: string);\n"
            "begin\n"
            "  E := D + 'xy';\n"
            "end;\n"
            "begin\n"
            "end.\n"),
    "UC3": ("unit UC3;\n"
            "interface\n"
            "procedure P(var D: string; var E: string);\n"
            "implementation\n"
            "procedure P(var D: string; var E: string);\n"
            "begin\n"
            "  E := D + 'xy';\n"
            "end;\n"
            "begin\n"
            "end.\n"),
    "UC4": ("unit UC4;\n"
            "interface\n"
            "procedure P(var D: string);\n"
            "implementation\n"
            "procedure P(var D: string);\n"
            "begin\n"
            "  D := D + 'xy';\n"
            "end;\n"
            "begin\n"
            "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".TPU" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        tpu = parse_tpu(out[name + ".TPU"])
        code = tpu.code if isinstance(tpu.code, bytes) else tpu.code()
        ins = list(disassemble(code, 0, set()))
        for n, insn in enumerate(ins):
            if insn.mnemonic in ("call", "lcall"):
                for ctx in ins[max(0, n - 10):n + 5]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
