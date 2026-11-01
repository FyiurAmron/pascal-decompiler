"""As-written probe for docs/visions/vision_streqescape.md.

Compiles the vision (repeat-read loop, mid-loop
frame-frame str_eq escaping to the loop exit, until on a
second pair) under 7.01 and 7.0 and dumps P's body.
Decides whether Break compiles in repeat, and whether
the escape lowers to str_eq plus je-forward-to-exit like
the game (0x977B/0x9D30).

Outcome: E1 (Break) and G1 (goto) both lower to
skip-over-jump under 7.01 and 7.0, so no lone if spells
the game bytes. O1 (compound or-until) reproduces
`str_eq; je EXIT; str_eq; jne TOP` under both versions.
O3 (default directives) matches O1 byte for byte: TPC
short-circuits by default, no directive needed. O2
(explicit {$B+}) evaluates completely through boolean
temporaries, pinning the directive axis.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests
     python3 probes/py/streqescape_probe.py [E1]
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

E1 = """program E1;

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
begin
  repeat
    ReadLn(F, A);
    if A = B then Break;
  until A = C;
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.
"""

O1 = """program O1;

{$B-}

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
begin
  repeat
    ReadLn(F, A);
  until (A = B) or (A = C);
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.
"""

O2 = O1.replace("program O1;", "program O2;").replace("{$B-}",
                                                      "{$B+}")

G1 = """program G1;

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
label L;
begin
  repeat
    ReadLn(F, A);
    if A = B then goto L;
  until A = C;
L:
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.
"""

O3 = O1.replace("program O1;\n\n{$B-}\n", "program O3;\n")

CANDS = {"E1": E1, "O1": O1, "O2": O2, "O3": O3, "G1": G1}


def dump(exe, tag):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    print("=" * 20, tag, "main size", len(seg))
    for ins in disassemble(seg, 0, set()):
        print("  %04X %-24s %s" % (ins.addr, ins.raw.hex(" "),
                                   ins.text))


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for ver in ("7.01", "7.0"):
        names = [n for n in CANDS if only is None or n == only]
        out = dosbox.compile_all(ver, {n: CANDS[n] for n in names})
        for name in names:
            if name + ".EXE" not in out:
                log = out.get(name + ".LOG", b"").decode("latin1")
                print("=" * 20, ver, name, "COMPILE-FAIL",
                      [l for l in log.splitlines() if "rror" in l][:3])
                continue
            dump(out[name + ".EXE"], ver + "/" + name)
