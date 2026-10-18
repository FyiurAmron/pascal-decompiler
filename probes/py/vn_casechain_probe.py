"""Case-on-word with byte tests inside branches; exit keyword.

Artifact rung: cmp word [G],700 ; jl NEXT ; cmp byte [B],1 ; je LEVEL
(G first, B second, both direct, false falling through). Test whether
a range case on the word with a byte test in the branch yields it,
and what `exit` lowers to.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var B: Byte;", "var G, H: Integer;",
        "var F: Text;", "label L, NEXT;", "begin", "  Assign(F, 'x');",
        "  Rewrite(F);", "  B := 1;", "  G := 1;", "  H := 1;"]
TAIL = ["NEXT:", "  H := H + 2;", "L:", "  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    "CG1": build("CG1", ["  case G of",
                         "    700..MAXINT: if B = 1 then goto L;",
                         "  end;"]),
    "CG2": build("CG2", ["  case G of",
                         "    700..MAXINT: begin end;", "  end;"]),
    "CG3": build("CG3", ["  case G of",
                         "    700..MAXINT: H := H + 1;", "  end;"]),
    "CG4": build("CG4", ["  case G of",
                         "    0..699: goto NEXT;",
                         "    700..MAXINT: H := H + 1;", "  end;"]),
    # exit in a nested procedure, called from main
    "EX1": "\r\n".join([
        "program EX1;", "var G, H: Integer;", "var F: Text;",
        "procedure P;", "begin",
        "  G := 1;",
        "  if G = 1 then exit;",
        "  G := G + 1;",
        "end;", "begin", "  Assign(F, 'x');", "  Rewrite(F);",
        "  H := 1;", "  P;", "  H := H + 2;", "end."]),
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
                if (0x38 <= i.addr <= 0x70 or (name == "EX1"
                                                and i.addr <= 0x60)) \
                        and i.mnemonic not in ("push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
