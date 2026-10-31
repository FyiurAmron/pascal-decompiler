"""Hidden string-temp SIZE battery (TP 7.01).

Vision: PREFIX_26's two hidden temps share base B5C but
differ in size (254 vs 256 bytes). Turbo Pascal must size
temps per statement: candidate rules are dest-maxlen+1,
src-maxlen+1, concat-operand bound, or fixed 256. Each
case compiles one statement; PASS reports temp size =
frame minus the no-temp baseline frame. Perturbations:
dest type, src type, expr shape, consumer.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/tempsize_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment

TEMPLATE = """program %s;
var G1, G2: string;
var GC: Char;
var I: Byte;
procedure Q(A0: string);
begin
end;
procedure P(A0: string);
var S, T, D: string;
var D10: string[10];
var D253: string[253];
var S10: string[10];
var C1: Char;
%s
begin
  S := 'abcdefghij'; T := 'xyz'; D := 'd';
  G1 := 'g1'; G2 := 'g2'; I := 2; GC := 'c';
  S10 := 's10'; D10 := 'd10'; D253 := 'd253'; C1 := 'k';
  %s
end;
begin
  P('x');
end.
"""

CASES = {
    "Z0": ("", "I := 1;"),
    "Z1": ("", "D := Copy(A0, 1, 5);"),
    "Z2": ("", "D10 := Copy(A0, 1, 5);"),
    "Z3": ("", "D253 := Copy(A0, 1, 5);"),
    "Z4": ("", "D := Copy(S10, 1, 5);"),
    "Z5": ("", "Q(G1 + G2);"),
    "Z6": ("", "Q(C1 + G1);"),
    "Z7": ("", "Q(GC);"),
    "Z8": ("", "D := GC + G1;"),
    "Z9": ("", "D := 'lit' + G1;"),
    "Z10": ("", "Q(Copy(A0, 1, 5));"),
    "Z11": ("", "D10 := G1 + G2;"),
    "Z12": ("", "D := Copy(A0, I, I + 1);"),
    "Z13": ("", "D := Copy(A0, Length(T) + 1, Length(S));"),
    "Z14": ("", "D10 := Copy(A0, Length(T) + 1, Length(S));"),
}


def frame_of(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    frames = []
    at = 0
    while True:
        at = seg.find(bytes.fromhex("5589e5"), at)
        if at < 0:
            break
        tail = seg[at:at + 24]
        sub = tail.find(bytes.fromhex("81ec"))
        if 0 <= sub <= 16:
            frames.append(int.from_bytes(
                tail[sub + 2:sub + 4], "little"))
        at += 3
    return max(frames)


def main():
    srcs = {n: TEMPLATE % (n, extra, stmt)
            for n, (extra, stmt) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    base = None
    if "Z0.EXE" in out:
        base = frame_of(out["Z0.EXE"])
        print("Z0 baseline frame=0x%X" % base)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print(name, "FAILED:", log.strip().splitlines()[-2:])
            continue
        fr = frame_of(out[name + ".EXE"])
        print("%s frame=0x%X tempsize=%s"
              % (name, fr,
                 ("0x%X" % (fr - base)) if base else "?"))


if __name__ == "__main__":
    if "--help" in sys.argv:
        print(__doc__)
    else:
        main()
