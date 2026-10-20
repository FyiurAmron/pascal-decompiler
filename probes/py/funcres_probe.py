"""Far function vs procedure exit idiom (66A7 word-result rule).

OTCHLAN 0D57:66A7 ends `mov [bp-2],ax ; mov ax,[bp-2] ;
mov sp,bp ; pop bp ; retf 2` - a computed local reloaded
to AX at teardown. Question: does TPC emit this
temp-reload idiom specifically for function results, or
do procedures share it? Battery (7.01): a far Word
function assigning its result through a temp, an
Integer function likewise, and two procedures - one
ending with a bare computed AX, one with an explicit
reload - compared at the exit sequence. FB extends the
same question to Boolean results: both 0 and 1 stores
to a byte temp followed by `mov al,[bp-N]`, the idiom
OTCHLAN 13ED:3645 uses.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program FUNCRES;",
    "var G, H: Integer;",
    "function FF(X: Word): Word; far;",
    "var T: Word;",
    "begin",
    "  T := X div 2;",
    "  FF := T + 1;",
    "end;",
    "function FI(X: Word): Integer; far;",
    "var T: Word;",
    "begin",
    "  T := X div 2;",
    "  FI := T + 1;",
    "end;",
    "function FB(X: Word): Boolean; far;",
    "begin",
    "  if X = 0 then FB := True else FB := False;",
    "end;",
    "procedure PB(X: Word); far;",
    "var T: Word;",
    "begin",
    "  T := X div 2;",
    "  G := T + 1;",
    "end;",
    "procedure PR(X: Word); far;",
    "var T: Word;",
    "begin",
    "  T := X div 2;",
    "  G := T + 1;",
    "  H := T;",
    "end;",
    "begin",
    "  G := FF(100);",
    "  H := FI(100);",
    "  if FB(100) then G := 1;",
    "  PB(100);",
    "  PR(100);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"FUNCRES": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "FUNCRES.EXE" not in out:
        log = out.get("FUNCRES.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["FUNCRES.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("retf", "ret", "retn"):
            for c in ins[max(0, n - 8):n + 1]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")
