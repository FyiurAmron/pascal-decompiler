"""Byte-selector case forms (artifact fingerprint: cmp byte [mem],1 ; je).

The 872Eh rungs test B025C (a byte cell) with the MEMORY byte form and
a direct conditional (`cmp byte [25c],1 ; je 87A2`), which no if or
Integer case reproduced. Battery: case on a Byte variable - single
value, shared branch, non-goto branch, multiple values.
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
    "BC1": build("BC1", ["  case B of", "    1: goto L;", "  end;"]),
    "BC2": build("BC2", ["  case B of", "    1, 2: goto L;", "  end;"]),
    "BC3": build("BC3", ["  case B of", "    1: begin end;", "  end;"]),
    "BC4": build("BC4", ["  case B of", "    1: H := H + 1;", "  end;"]),
    "BC5": build("BC5", ["  if G < 700 then goto NEXT;",
                         "  case B of", "    1: H := H + 1;", "  end;"]),
    "BC6": build("BC6", ["  if G < 700 then goto NEXT;",
                         "  case B of", "    1: goto L;", "  end;"]),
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
                if 0x38 <= i.addr <= 0x68 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
