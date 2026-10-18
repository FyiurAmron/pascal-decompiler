"""Mixed far/near and-chain head (`cmp ; jcc +3 ; jmp JOIN` first).

Hypothesis: an `and` chain whose join sits past short range from
the FIRST guard only compiles the first rung as the two-jump form
(`jcc +3 ; E9`) and the later rungs as direct rel8 jccs - exactly
BOMBKI 29C1h's `cmp [018C],0Fh ; jg +3 ; jmp 2A4Ah` followed by
`jle/jge/jle 2A4Ah`. The body length is tuned so the join is
>127 bytes from guard 1's inverted jcc and <=127 from guard 2's.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var G1, G2, G3, H: Integer;",
        "var B: ShortInt;", "begin", "  G1 := 1;", "  G2 := 1;",
        "  G3 := 1;", "  B := 1;", "  H := 1;"]
TAIL = ["  H := H + 3;", "end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


PAD = ["    H := H + 9;"] * 12   # 12 * 9 bytes = 108-byte body

CASES = {
    # the artifact's mixed chain: far from guard 1, near from 2..4
    "MX1": build("MX1", ["  if (G1 > 15) and (G2 > 11) and (G3 < 90)",
                         "     and (B > 0) then begin"] + PAD + ["  end;"]),
    # shorter body: every rung direct
    "MX2": build("MX2", ["  if (G1 > 15) and (G2 > 11) and (G3 < 90)",
                         "     and (B > 0) then begin", "    H := H + 9;",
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
                if 0x38 <= i.addr <= (0x140 if name == "MX1" else 0x90) \
                        and i.mnemonic not in ("push", "pop"):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
