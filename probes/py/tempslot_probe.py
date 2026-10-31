"""Hidden string-temp slot selection (TP 7.01).

Context: OTCHLAN PREFIX_26 (frame 0xC5C) places most
hidden string temps at [bp-0xC5C] (frame bottom) but a
few at [bp-0xC5A] (two bytes up): a chain fed to a call
(game 0xAB92), char-definers fed to a call (0xADF1/
0xAED6), and a Copy with computed Length operands
(0xC3CD). Question: does the slot follow the statement
shape alone (then single-statement procedures show it)
or some cross-statement interference? Each case is one
statement in its own procedure; PASS reports each
statement's temp slot relative to its frame bottom.
Cases:
  T1 D := Copy(G1, I, 1) (simple Copy baseline)
  T2 D := Copy(S, Succ(Succ(Length(T) + 6)),
       Length(S) - 6 - Length(T)) (computed Copy)
  T3 Q(G1 + G2) (global chain fed to call)
  T4 D := L1 + L2 (local chain closed by assign)
  T5 Q(L1 + L2) (local chain fed to call)
  T6 D := G1 + G2 (global chain closed by assign)
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/tempslot_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

TEMPLATE = """program %s;
var G1, G2: string;
var I: Byte;
procedure Q(A0: string);
begin
end;
procedure P;
var S, T, D, L1, L2: string;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2;
  %s
end;
begin
  P;
end.
"""

CASES = {
    "T1": "D := Copy(G1, I, 1);",
    "T2": ("D := Copy(S, Succ(Succ(Length(T) + 6)), "
           "Length(S) - 6 - Length(T));"),
    "T3": "Q(G1 + G2);",
    "T4": "D := L1 + L2;",
    "T5": "Q(L1 + L2);",
    "T6": "D := G1 + G2;",
}

BIGFRAME = """program %s;
var G1, G2: string;
var I: Byte;
procedure Q(A0: string);
begin
end;
procedure P(A0: string);
var S, T, D, L1, L2: string;
var B1, B2: Byte;
var W1: Word;
var N1: Integer;
begin
  S := 'abcdefghij'; T := 'xyz'; L1 := 'p'; L2 := 'q';
  G1 := 'g1'; G2 := 'g2'; I := 2; B1 := 1; W1 := 3;
  %s
end;
begin
  P('x');
end.
"""

BIGCASES = {
    "M1": ("D := Copy(G1, I, 1);\n"
           "  D := Copy(S, Succ(Succ(Length(T) + 6)), "
           "Length(S) - 6 - Length(T));\n"
           "  Q(G1 + G2);"),
    "M2": ("Q(G1 + G2);\n"
           "  D := Copy(S, Succ(Succ(Length(T) + 6)), "
           "Length(S) - 6 - Length(T));\n"
           "  D := Copy(G1, I, 1);"),
    "M3": ("D := Copy(S, Succ(Succ(Length(T) + 6)), "
           "Length(S) - 6 - Length(T));"),
    "M4": "Q(G1 + G2);",
}


def slots(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    # P's frame: `55 89 E5` prologues followed by `81 EC NNNN`.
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
    # Hidden temps: `8D BE DDDD` lea depths past the named
    # locals (S,T,D,L1,L2 take the first five 0x100 levels).
    temps = set()
    at = 0
    while True:
        at = seg.find(bytes.fromhex("8dbe"), at)
        if at < 0:
            break
        depth = int.from_bytes(seg[at + 2:at + 4], "little",
                               signed=True)
        if depth < 0:
            temps.add(-depth)
        at += 2
    deep = sorted((t for t in temps if t > 0x500), reverse=True)
    return frame, ["0x%X(-%d)" % (t, frame - t) for t in deep[:3]]


def stmt_slots(exe, frame):
    """Temp slots in first-appearance order (bottom 0x200)."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    seen = []
    at = 0
    while True:
        at = seg.find(bytes.fromhex("8dbe"), at)
        if at < 0:
            break
        depth = int.from_bytes(seg[at + 2:at + 4], "little",
                               signed=True)
        if depth < 0 and -depth >= frame - 0x200 \
                and -depth not in seen:
            seen.append(-depth)
        at += 2
    return ["0x%X(-%d)" % (t, frame - t) for t in seen]


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, stmt)
            for name, stmt in CASES.items()}
    srcs.update({name: BIGFRAME % (name, stmt)
                 for name, stmt in BIGCASES.items()})
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    good = True
    for name in list(CASES) + list(BIGCASES):
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        frame, temps = slots(out[name + ".EXE"])
        extra = ""
        if name in BIGCASES:
            extra = " order:" + ",".join(
                stmt_slots(out[name + ".EXE"], frame))
        print(name, "frame=0x%X" % frame, "temps:", temps,
              extra)
    sys.exit(0 if good else 1)
