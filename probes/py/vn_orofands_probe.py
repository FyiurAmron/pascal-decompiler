"""Or-of-ands with a BODY (the level-up shape at 872Eh).

Hypothesis (vision rewrite): the 872Eh region is ONE compound if -
  if ((G >= 700) and (B = 1)) or ((G >= 725) and (B = 2)) ...
     then begin <level-up> end;
- whose or-chain threads the disjunct TRUE to the body as a direct
  conditional and lets both failures fall to the next disjunct. If so
  the artifact's `jl NEXT ; ... ; je BODY` pair is plain or-chain
  codegen and no jump fold is involved.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var B: ShortInt;", "var G, H: Integer;",
        "var F: Text;", "label LEVEL;", "begin", "  Assign(F, 'x');",
        "  Rewrite(F);", "  B := 1;", "  G := 1;", "  H := 1;"]
TAIL = ["LEVEL:", "  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    # single disjunct (and), body
    "OR1": build("OR1", ["  if (G >= 700) and (B = 1) then begin",
                         "    H := H + 9;", "  end;"]),
    # two disjuncts, the artifact's shape
    "OR2": build("OR2", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= 725) and (B = 2)) then begin",
                         "    H := H + 9;", "  end;"]),
    # three disjuncts
    "OR3": build("OR3", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= 725) and (B = 2))",
                         "     or ((G >= 730) and (B = 3)) then begin",
                         "    H := H + 9;", "  end;"]),
    # disjunct with a computed threshold
    "OR4": build("OR4", ["  if ((G >= 700) and (B = 1))",
                         "     or ((G >= B + 735) and (B > 3)) then begin",
                         "    H := H + 9;", "  end;"]),
    # the artifact's doubled term spellings
    "OR5": build("OR5", ["  if ((B > 8) and (G >= 2 * B + 735)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR6": build("OR6", ["  if ((B > 8) and (G >= B + B + 735)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR7": build("OR7", ["  if ((B > 8) and (G >= B + (B + 735))) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR8": build("OR8", ["  if ((B > 8) and (G >= B + 735 + B)) then begin",
                         "    H := H + 9;", "  end;"]),
    "OR9": build("OR9", ["  if ((B > 8) and (G >= ((B + 735) + B))) then begin",
                         "    H := H + 9;", "  end;"]),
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
                if 0x38 <= i.addr <= 0x80 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
