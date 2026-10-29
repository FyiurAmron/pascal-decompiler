"""Copy-function bounded assigns: temp shape vs direct shape (TP 7.01).

Context: OTCHLAN pre-entry 0x399 shells do
`Copy(A0-sub, i, n)` into a frame temp, then a bounded
`str_insert` (maxlen 0x14) temp-to-dest copy
(vision_copyfntail.md). The question is whether stock
TPC 7.01 emits the single statement `L := Copy(...)`
through a hidden temp plus a bounded tail, or straight
into the destination (which would make the game temp a
real source temp).
Cases (A0: string param; L118: string[20];
L255: string[255]; K: array[0..9] of string[20]):
  C1  L118 := Copy(A0, 1, 4) (the game 03 shape)
  C2  L255 := Copy(A0, 1, 4) (255-cap dest control)
  C3  L21A := Copy(A0, 1, 4); L118 := L21A (two-statement
      control: explicit temp plus bounded assign)
  C4  L255 := Copy(K[J], I, 1) (table-elem source)
For each build prints the whole P body so the call window
plus whatever follows it can be compared byte for byte.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/copyfntail_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
var K: array[0..9] of string[20]; N: Word;
procedure P(A0: string);
var L21A, L118: string[20]; L255: string[255]; I, J: Word;
begin
  %s
end;
begin
  N := 0; P('abcdefgh');
end.
"""

CASES = {
    "C1": "L118 := Copy(A0, 1, 4);",
    "C2": "L255 := Copy(A0, 1, 4);",
    "C3": "L21A := Copy(A0, 1, 4); L118 := L21A;",
    "C4": "J := 3; I := 2; L255 := Copy(K[J], I, 1);",
}


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    print(name, "P body:")
    for ins in body:
        print("   ", name, hex(ins.addr), ins.mnemonic,
              (ins.op_str or ""), ins.raw.hex())
    print(name, "------")


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, stmt)
            for name, stmt in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        show(name, out[name + ".EXE"])
    sys.exit(0 if good else 1)
