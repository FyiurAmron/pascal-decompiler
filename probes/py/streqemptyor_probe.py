"""As-written probe for docs/visions/vision_streqemptyor.md.

Compiles the vision (const-limit far-body for-to over a
record array, if-or body with an empty first disjunct)
under 7.01 and 7.0 and dumps P's body. Decides the
empty-test lowering (length-byte cmp vs str_eq), the
mul-index addressing, the if-or threading, and the
const-limit far for skeleton against the game
(0xC2D5..0xC3CA).

Outcome: S1 as-written reproduces the for skeleton
(`mov [I],1; jmp; inc`), the mul-index addressing with
the 8B `mov di, ax`, the empty first disjunct as a
length-byte `cmp` plus `je`, and the far for-tail
(`cmp 20; je EXIT; jmp-near INC`) under both versions;
only the second disjunct threads near (`jne PAST`) for
the short then-block. S2 (then-block past 127 bytes)
reproduces the full game threading (`cmp; je THEN;
str_eq; je THEN; E9 PAST`) under both 7.01 and 7.0.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests
     python3 probes/py/streqemptyor_probe.py [S1]
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

S1 = """program S1;

type
  R = record
    F0: string[10];
    F1: string[100];
  end;

var
  T: array[1..20] of R;
  G: string;

procedure P(S: string);
var
  I: Word;
  A, B: string;
  J: Byte;
begin
  A := S;
  for I := 1 to 20 do
    if (T[I].F0 = '') or (T[I].F0 = A) then begin
      B := '';
      for J := 1 to Length(G) do
        B := B + Copy(G, J, 1);
    end;
end;

begin
  G := 'g';
  P('p');
end.
"""

S2 = S1.replace("program S1;", "program S2;").replace(
    """      B := '';
      for J := 1 to Length(G) do
        B := B + Copy(G, J, 1);""",
    """      B := '';
      for J := 1 to Length(G) do
        B := B + Copy(G, J, 1);
      B := B + A + G;
      if B = A then
        B := G + A + B + G;
      B := Copy(B + B, 1, 10);""")

CANDS = {"S1": S1, "S2": S2}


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
