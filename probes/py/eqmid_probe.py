"""Equal string goto to a mid-body far label (BOMBKI 09D7 tails).

Game BOMBKI 0xB396/0xB65D: str_eq `jne JOIN ; jmp F5C2`
meaning `if S = 'lit' then goto MIDFAR` where the target
is mid-body (live LF5C2), not the body end. The GOTOP
probe banks the body-end `=` lowering and GOTOP2 the
mid-body `<>` lowering; this battery closes the square:
near and far `if S = 'lit' then goto L` with a mid-body
target - which lowering TPC picks per distance,
byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["X%03d" % i for i in range(40)]
SRC = ("\r\n".join(
    ["program EQMID;",
     "var S: string;",
     "label LNEAR, LFAR;",
     "begin",
     "  S := 'ABCDEF';",
     "  if S = 'XYZ' then goto LNEAR;",
     "LNEAR:",
     "  S := 'QWERTY';",
     ] + ["  WriteLn('%s');" % p for p in PADS] + [
     "  if S = 'WXYZ' then goto LFAR;",
     ] + ["  WriteLn('Q%s');" % p for p in PADS] + [
     "LFAR:",
     "  WriteLn(S);",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"EQMID": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "EQMID.EXE" not in out:
        log = out.get("EQMID.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["EQMID.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jmp"):
            for c in ins[max(0, n - 9):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")
