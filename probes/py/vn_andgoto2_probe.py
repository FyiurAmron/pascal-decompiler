"""Numeric+numeric and-goto threading, near and far (dispatch ladders).

The committed dispatch region (BOMBKI 872Eh) shows the original
compiling `if (G01D4 >= 700) and (B025C = 1) then goto L` as
`jl skip ; je L` (the direct last-conjunct conditional), while the
folded source compiled through TPC 7.01 measured `jl skip;
jne +2; eb L` (+2). Battery: numeric+numeric and-goto with the
join label near (+0x5B) and far; string+numeric near, for the
ANDGOTO record.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["  H := H + 1;" for _ in range(70)]
CASES = {
    # near join: label comes right after the statement
    "GGNEAR": "\r\n".join(
        ["program GGNEAR;", "var G, H: Integer;", "label L1;", "begin",
         "  G := 1;", "  H := 1;",
         "  if (G >= 700) and (H = 1) then goto L1;",
         "  H := H + 2;",
         "L1:", "  H := H + 3;", "end."]),
    # far join: pads between
    "GGFAR": "\r\n".join(
        ["program GGFAR;", "var G, H: Integer;", "label L1;", "begin",
         "  G := 1;", "  H := 1;",
         "  if (G >= 700) and (H = 1) then goto L1;"] + PADS + [
         "  H := H + 2;",
         "L1:", "  H := H + 3;", "end."]),
    # nested spelling, near
    "GGNEST": "\r\n".join(
        ["program GGNEST;", "var G, H: Integer;", "label L1;", "begin",
         "  G := 1;", "  H := 1;",
         "  if G >= 700 then begin if H = 1 then goto L1; end;",
         "  H := H + 2;",
         "L1:", "  H := H + 3;", "end."]),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=300)
    for name in sorted(CASES):
        exe = out.get(name + ".EXE")
        if exe is None:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "rror" in l]
            print(name, "COMPILE-FAIL", err[:1])
            continue
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        print("==", name)
        for i in disassemble(seg, 0, set()):
            if i.mnemonic in ("jmp", "je", "jne", "jl", "jle", "jg", "jge",
                              "cmp") and i.addr < 0x60:
                print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
