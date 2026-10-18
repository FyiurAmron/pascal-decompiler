"""If/case ladder candidates for the 872Eh rung pair.

Artifact: cmp word [G],700 ; jl NEXT ; cmp byte [B],1 ; je LEVEL
(false falls through to NEXT). Candidates that could emit the direct
false-exit je: if-else nesting, case-in-if, if-in-case, empty else.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var B: Byte;", "var G, H: Integer;",
        "var F: Text;", "label NEXT, LEVEL;", "begin",
        "  Assign(F, 'x');", "  Rewrite(F);", "  B := 1;", "  G := 1;",
        "  H := 1;"]
TAIL = ["NEXT:", "  H := H + 2;", "LEVEL:", "  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    "L1": build("L1", ["  if G >= 700 then begin",
                       "    if B = 1 then begin", "      H := H + 9;",
                       "    end else begin", "      goto NEXT;",
                       "    end;", "  end else begin",
                       "    goto NEXT;", "  end;"]),
    "L2": build("L2", ["  if G >= 700 then",
                       "    if B = 1 then begin", "      H := H + 9;",
                       "    end else", "      goto NEXT;"]),
    "L3": build("L3", ["  if G >= 700 then",
                       "    case B of", "      1: H := H + 9;",
                       "    else", "      goto NEXT;", "    end;"]),
    "L4": build("L4", ["  if (G >= 700) and (B = 1) then begin",
                       "    H := H + 9;", "  end;"]),
    "L5": build("L5", ["  if G >= 700 then begin",
                       "    if B = 1 then goto LEVEL;",
                       "  end;"]),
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
                if 0x38 <= i.addr <= 0x64 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
