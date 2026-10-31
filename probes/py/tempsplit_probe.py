"""Temp-slot split bisection (TP 7.01).

Vision: PREFIX_26 uses two hidden string temps (game
offsets 0xC5A and 0xC5C) selected per statement: call-arg
temps and the computed-args Copy land shallower, plain
Copy/concat assigns land at the bottom. Single statements
and short pairs (tempslot_probe T/M-leg) never split, so
the trigger is longer-range: replicate the game's
temp-statement sequence in order and add statements one
at a time; the prefix where a second slot appears names
the trigger. PASS reports per-prefix slot count.
Perturbations if the full sequence splits: drop each
statement (leave-one-out), swap order, change dest
(global/local), simplify K args.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/tempsplit_probe.py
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
procedure Q3(A0: string; A1: string; A2: string);
begin
end;
procedure P(A0: string);
var S, T, D, L1, L2: string;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2; GC := 'c';
  %s
end;
begin
  P('x');
end.
"""

# Game order: A925 A950 AA18 AA67 AB92 ADF1 C227 C27A C3CD(K).
SEQ = [
    "G1 := Copy(A0, 1, I - 1);",
    "G2 := Copy(A0, I + 1, Length(A0));",
    "D := Copy(G1, I, 1);",
    "L2 := L1 + L2;",
    "Q(G1 + G2);",
    "Q3(GC, G1, G2);",
    "L1 := Copy(G2, I, 1);",
    "L1 := L1 + L2;",
    ("D := Copy(A0, Succ(Succ(Length(T) + 6)), "
     "Length(A0) - 6 - Length(T));"),
]


def slots(exe):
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
    frame = max(frames)
    temps = set()
    at = 0
    while True:
        at = seg.find(bytes.fromhex("8dbe"), at)
        if at < 0:
            break
        depth = int.from_bytes(seg[at + 2:at + 4], "little",
                               signed=True)
        if depth <= -0x700:
            temps.add(-depth)
        at += 2
    return frame, sorted(temps)


FLOW = """program %s;
var G1, G2: string;
var GC: Char;
var I: Byte;
procedure Q(A0: string);
begin
end;
procedure Q3(A0: string; A1: string; A2: string);
begin
end;
procedure P(A0: string);
label Done, Loop;
var S, T, D, L1, L2: string;
var I2: Integer;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2; GC := 'c';
  %s
  if G1 = 'q' then goto Done;
  I2 := 1;
Loop:
  %s
  I2 := I2 + 1;
  if I2 <= 3 then goto Loop;
  %s;
Done: ;
end;
begin
  P('x');
end.
"""

FARTMPL = """program %s;
var G1, G2: string;
var GC: Char;
var I: Byte;
{$F+}
procedure Q(A0: string);
begin
end;
procedure Q3(A0: string; A1: string; A2: string);
begin
end;
{$F-}
procedure P(A0: string);
var S, T, D, L1, L2: string;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2; GC := 'c';
  %s
end;
begin
  P('x');
end.
"""


def main():
    srcs = {"S%d" % n: TEMPLATE % ("S%d" % n, "\n  ".join(SEQ[:n]))
            for n in range(1, len(SEQ) + 1)}
    full = "\n  ".join(SEQ)
    srcs["F9"] = FLOW % ("F9", "\n  ".join(SEQ[:6]),
                         "\n  ".join(SEQ[6:8]), SEQ[8].rstrip(";"))
    srcs["R9"] = FARTMPL % ("R9", full)
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    out70 = dosbox.compile_all("7.0", {"V70": TEMPLATE % ("V70", full)},
                               timeout=240)
    out55 = dosbox.compile_all("5.5", {"V55": TEMPLATE % ("V55", full)},
                               timeout=240)
    out.update(out70)
    out.update(out55)
    for name in (["S%d" % n for n in range(1, len(SEQ) + 1)]
                   + ["F9", "R9", "V70", "V55"]):
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print(name, "FAILED:", log.strip().splitlines()[-2:])
            continue
        frame, temps = slots(out[name + ".EXE"])
        rel = ["0x%X(-%d)" % (t, frame - t) for t in temps]
        print("%s frame=0x%X slots=%d %s"
              % (name, frame, len(temps), rel))


if __name__ == "__main__":
    if "--help" in sys.argv:
        print(__doc__)
    else:
        main()
