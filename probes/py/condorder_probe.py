"""Does TPC normalize `and`-conjunct order? (TP 7.01).

Context: the TODO comparison-chain heuristic sorts same-operand
`<`/`<=`/`>`/`>=` conjuncts (`>`/`>=` first). The game ladder
renders unsorted with a green link, so the heuristic is link-safe
only if TPC compiles both orders identically. Cases mirror the
game shell (Integer A0/A1, var string A2): PA/PB the float pair
in both orders, PC/PD a pure-integer `and` pair, PE/PF an `or`
pair. PASS (premise holds): zero unmasked byte diffs within
each pair. FAIL: first diff offset + context printed per pair.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3
probes/py/condorder_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

TEMPLATE = """program %s;
procedure P(A0: Integer; A1: Integer; var A2: string);
begin
  %s
end;
var S: string;
begin
  S := '';
  P(3, 100, S);
end.
"""

CASES = {
    "PA": "if (A0 < A1 * 0.01) and (A0 > 0) then A2 := 'x';",
    "PB": "if (A0 > 0) and (A0 < A1 * 0.01) then A2 := 'x';",
    "PC": "if (A0 < 5) and (A0 > 0) then A2 := 'x';",
    "PD": "if (A0 > 0) and (A0 < 5) then A2 := 'x';",
    "PE": "if (A0 < 5) or (A0 > 0) then A2 := 'x';",
    "PF": "if (A0 > 0) or (A0 < 5) then A2 := 'x';",
}


def masked(exe):
    mz = parse_mz(exe)
    img = bytearray(mz.image)
    for _, off in mz.relocs:
        for k in (off, off + 1):
            if k < len(img):
                img[k] = 0
    return bytes(img)


def main():
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=240)
    imgs = {}
    for name in CASES:
        exe = out.get(name + ".EXE")
        if exe is None:
            print(name, "COMPILE FAIL")
            return
        imgs[name] = masked(exe)
    for a, b in (("PA", "PB"), ("PC", "PD"), ("PE", "PF")):
        x, y = imgs[a], imgs[b]
        diffs = [i for i in range(min(len(x), len(y)))
                 if x[i] != y[i]]
        diffs += list(range(min(len(x), len(y)),
                            max(len(x), len(y))))
        print("%s vs %s: %d diffs (lens %d/%d)" % (
            a, b, len(diffs), len(x), len(y)))
        if diffs:
            i = diffs[0]
            print("   first at %04X: %s / %s" % (
                i, x[max(0, i - 8):i + 16].hex(" "),
                y[max(0, i - 8):i + 16].hex(" ")))


if __name__ == "__main__":
    main()
