"""Wider construct battery: which keywords emit direct conditionals?

The 872Eh vision needs `jl <code A> ; ... ; je <code B>` (two direct
conditionals, distinct code targets, the false falling through).
Tried so far: if/goto/and/or/not, nested, twins (all two-jump).
Untried keywords: case (sparse, ranges, branches with gotos), exit,
while/repeat wrappers, with, backward gotos. Raw bytes, both oracles.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var G, H, K: Integer;", "var F: Text;",
        "label L, NEXT, BACK;", "begin", "  Assign(F, 'x');",
        "  Rewrite(F);", "  G := 1;", "  H := 1;", "  K := 1;"]
TAIL = ["NEXT:", "  H := H + 2;", "L:", "  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    # sparse case, branch body is a forward goto
    "CS1": build("CS1", ["  case H of", "    1: goto L;", "  end;"]),
    # sparse case with two values sharing a branch
    "CS2": build("CS2", ["  case H of", "    1, 2: goto L;", "  end;"]),
    # case on ranges with a nested if-goto branch
    "CS3": build("CS3", ["  case G of",
                         "    700..724: if H = 1 then goto L;",
                         "  end;"]),
    # threshold if then a sparse case with the goto branch
    "CS4": build("CS4", ["  if G < 700 then goto NEXT;",
                         "  case H of", "    1: goto L;", "  end;"]),
    # case with else
    "CS5": build("CS5", ["  case H of", "    1: ;",
                         "  else", "    goto NEXT;", "  end;"]),
    # backward conditional goto
    "BK1": build("BK1", ["BACK:", "  if H = 3 then goto L;"]),
    # while wrapper around a goto-if
    "WH1": build("WH1", ["  while H = 1 do begin",
                         "    if G >= 700 then goto L;",
                         "    H := H + 1;", "  end;"]),
}

if __name__ == "__main__":
    versions = sys.argv[1:] or ["7.01", "7.0"]
    for ver in versions:
        out = dosbox.compile_all(ver, CASES, timeout=300)
        for name in sorted(CASES):
            exe = out.get(name + ".EXE")
            if exe is None:
                log = out.get(name + ".LOG", b"").decode("latin1")
                err = [l for l in log.splitlines() if "rror" in l]
                print(ver, name, "COMPILE-FAIL", err[:1])
                continue
            mz = parse_mz(exe)
            lo, hi = main_segment(mz)
            seg = bytes(mz.image[lo:hi])
            print("== %s %s:" % (ver, name))
            for i in disassemble(seg, 0, set()):
                if 0x38 <= i.addr <= 0x70 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
