"""As-written probe for docs/visions/vision_streqdeclits.md.

Compiles the vision (value string param, five sequential
frame-vs-literal ifs with far var-param word stores)
under 7.01 and 7.0 and dumps P's body. Decides the
prologue copy, the per-site lowering, the far-store
shape, and the literal pooling order against the game
(0x13E0..0x148B, literals at cs:13D0..13DC).

Outcome: D1 as-written reproduces the prologue copy,
the five `lea/push; mov di; push cs; call str_eq;
jne +8; les; mov es:[di],N` sites, the literal pool
offsets (0/4/7/9/12), and `ret 8` byte-identically
under both 7.01 and 7.0.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests
     python3 probes/py/streqdeclits_probe.py [D1]
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

D1 = """program D1;

procedure P(A0: string; var A1: Word);
begin
  if A0 = 'dd;' then A1 := 1;
  if A0 = 'd;' then A1 := 2;
  if A0 = ';' then A1 := 3;
  if A0 = 'u;' then A1 := 4;
  if A0 = 'uu;' then A1 := 5;
end;

var
  W: Word;

begin
  P('dd;', W);
end.
"""

CANDS = {"D1": D1}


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
