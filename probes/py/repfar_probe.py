"""Probe 7.01 repeat/until far-exit lowerings for every common idiom.

RPFAR6 compiles far-body repeats over Word for all six relations,
RPFARSI6 the same over Integer (signed jumps), RPFARRM reg-mem
far exits (`until W1 = W2`, `until W1 > W2`), RPFARBYT byte far
exits, and RPFARNOT the `not` normalization (`until not (W = 10)`
takes the `<>` exit). Far bodies (40 statements) close with
`cmp ; jcc exit ; jmp top`, the exit keeping the jump's
taken-meaning: `je` exits on `=`, `jne` on `<>`, `ja`/`jg` on
`>`, `jae`/`jge` on `>=`, `jb`/`jl` on `<`, `jbe`/`jle` on `<=`.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/repfar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"  W := W + {100 + i};" for i in range(40))
IPADS = "\n".join(f"  I := I + {100 + i};" for i in range(40))
BPADS = "\n".join(f"  B := (B + {i}) mod 256;" for i in range(20))


def farbody(stmts, cond):
    return "  repeat\n%s\n  until %s;\n" % ("\n".join(stmts), cond)


CANDS = {
    "RPFAR6": """program RPFAR6;
var W: Word;
begin
%s
end.
""" % "".join(farbody(PADS.splitlines(), "W %s 10" % rel)
              for rel in ("=", "<>", ">", ">=", "<", "<=")),
    "RPFARSI6": """program RPFARSI6;
var I: Integer;
begin
%s
end.
""" % "".join(farbody(IPADS.splitlines(), "I %s 10" % rel)
              for rel in ("=", "<>", ">", ">=", "<", "<=")),
    "RPFARRM": """program RPFARRM;
var W1, W2: Word; W: Word;
begin
%s
%s
end.
""" % (farbody(PADS.splitlines(), "W1 = W2"),
       farbody(PADS.splitlines(), "W1 > W2")),
    "RPFARBYT": """program RPFARBYT;
var B: Byte;
begin
%s
end.
""" % "".join(farbody(BPADS.splitlines(), "B %s 5" % rel)
              for rel in ("=", ">", "<=")),
    "RPFARNOT": """program RPFARNOT;
var W: Word;
begin
%s
end.
""" % farbody(PADS.splitlines(), "not (W = 10)"),
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 4]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")
