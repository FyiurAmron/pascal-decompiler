"""Does any recorded toolchain fold a conditioned transfer into a
direct conditional? (BOMBKI 872Eh dispatch vision, probe battery.)

Structural claim under test: `if C then goto L` (numeric, near)
compiles to `JccNot L+2 ; JMP L` (+2 per rung) or to a direct `Jcc L`.
Battery on every recorded toolchain: bare goto-if, and-goto, nested
form, and the two-statement ladder. Raw bytes printed verbatim.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = ["  H := H + 1;" for _ in range(40)]
BASE = ["program %s;", "var G, H: Integer;", "var F: Text;",
        "label NEXT, L;", "begin", "  Assign(F, 'x');", "  Rewrite(F);",
        "  G := 1;", "  H := 1;"]
TAIL = ["  H := H + 2;", "NEXT:", "  H := H + 3;", "L:",
        "  H := H + 4;", "end."]


def build(name, body):
    return "\r\n".join(BASE + body + TAIL).replace("%s", name)


CASES = {
    "VN1": build("VN1", ["  if H = 1 then goto L;"]),
    "VN2": build("VN2", ["  if (G >= 700) and (H = 1) then goto L;"]),
    "VN3": build("VN3", ["  if G >= 700 then if H = 1 then goto L;"]),
    "VN4": build("VN4", ["  if G < 700 then goto NEXT;",
                         "  if H = 1 then goto L;"]),
    "VN5": build("VN5", ["  if (G < 700) or (H <> 1) then goto NEXT;",
                         "  goto L;"]),
    "VN6": build("VN6", ["  if (G < 700) or (H <> 1) then goto NEXT;"]),
    "VN7": build("VN7", ["  if not ((G < 700) or (H <> 1)) then goto L;"]),
    "VN8": build("VN8", ["  if (G >= 700) and (H = 1) then goto L",
                         "  else goto NEXT;"]),
    "VN9": build("VN9", ["  {$G+}", "  if (G >= 700) and (H = 1) then goto L;"]),
    "VNA": build("VNA", ["  {$G+}",
                         "  if (G < 700) or (H <> 1) then goto NEXT;",
                         "  goto L;"]),
}

if __name__ == "__main__":
    versions = sys.argv[1:] or ["7.01", "7.0"]
    for ver in versions:
        try:
            out = dosbox.compile_all(ver, CASES, timeout=300)
        except FileNotFoundError as exc:
            print(ver, "UNAVAILABLE:", exc)
            continue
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
                if 0x38 <= i.addr <= 0x60 and i.mnemonic not in ("push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
