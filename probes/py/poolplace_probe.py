"""Main-pool placement follows prior code size (TP 7.01).

Vision: vision_mainpool.md hypothesizes plain main-block assigns
(`G1270[B00DA].F0000 := '****'` etc.); the game pools the
literals at 0xC6DC+ only because procedures fill 0x0000-0xC6D8
ahead of the main entry (0xC92E). Cases vary the filler
procedure's code size; PASS if the pooled literal's address
moves with it (pool after prior code, ahead of the entry) in
both. PP3 pins the three pocket dest shapes: a global
string[100] takes maxlen 0x64, record-field table elements
(computed and constant index) take 0x46, all through the
same call. PP4 pins the ShortInt-counter cast: `Byte(J)`
reproduces the unsigned `xor ah, ah` widening where a bare
ShortInt index would emit `cbw`. Also prints the
bounded-copy call shape for `T[I] := 'lit'` against game
site 1.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3
probes/py/poolplace_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

TEMPLATE = """program %s;
var T: array[1..5] of string[70];
var I: Byte;
var G: Word;
procedure P;
begin
%s
end;
begin
  I := 2;
  G := 0;
  P;
  T[I] := '****';
end.
"""


def filler(n):
    return "\n".join("  G := G + %d;" % k for k in range(n))


TEMPLATE3 = """program %s;
type TRec = record
  F0: string[70];
end;
var G: string[100];
var R: array[1..5] of TRec;
var J: Byte;
begin
  J := 2;
  G := 'miasto.are';
  R[J].F0 := '****';
  R[1].F0 := '0001;1';
end.
"""


TEMPLATE4 = """program %s;
type TRec = record
  F0: string[70];
end;
var R: array[1..5] of TRec;
var J: ShortInt;
begin
  J := 2;
  R[Byte(J)].F0 := '****';
end.
"""


def main():
    srcs = {"PP1": TEMPLATE % ("PP1", filler(2)),
            "PP2": TEMPLATE % ("PP2", filler(120)),
            "PP3": TEMPLATE3 % "PP3",
            "PP4": TEMPLATE4 % "PP4"}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    for name in ("PP1", "PP2", "PP3", "PP4"):
        exe = out.get(name + ".EXE")
        if exe is None:
            print(name, "COMPILE FAIL")
            continue
        mz = parse_mz(exe)
        img = bytes(mz.image)
        lits = (b"\x04****", b"\x0amiasto.are", b"\x060001;1")
        pools = [(img.find(lit), lit) for lit in lits
                 if img.find(lit) >= 0]
        print("%s entry=%04X pools=%s" % (
            name, mz.ip,
            [(hex(p), lit[1:7]) for p, lit in pools]))
        for pool, lit in pools:
            ref = img.find(b"\xbf" + pool.to_bytes(2, "little"))
            print("   %s ref at %04X: %s" % (
                lit[1:], ref, img[ref:ref + 40].hex(" ")))


if __name__ == "__main__":
    main()
