"""Adjusted Copy index/count codegen (TP 7.01).

Context: OTCHLAN 17C6:P0004 copies with `Length(X)+2` as the
index, lowered as `mov al, [bp-N] ; xor ah, ah ; inc ax ;
inc ax ; push ax` - two `inc` for +2, which the shared
word_push_arg adjust arm does not parse (it takes one
inc/dec or an imm add/sub). Hypothesis: TPC emits repeated
`inc`/`dec` for small constant adjustments on the widened
byte path (each 1 byte vs 3 for `add ax, imm16`), for both
index and count positions, Length and variable bases.
Cases (S, T: string globals; I, J: Word globals):
  AD1  Copy(S, Length(T) + 2, Length(S))
  AD2  Copy(S, Length(T) - 2, Length(S))
  AD3  Copy(S, I + 2, 3)
  AD4  Copy(S, 1, Length(S) - 1)   (control: single dec)
  AD5  Copy(S, 1, Length(S) - 2)
  AD6  Copy(S, I + 3, 3)
For each build prints the pushed index/count setup bytes.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/copyadj_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "AD1": "D := Copy(S, Length(T) + 2, Length(S));",
    "AD2": "D := Copy(S, Length(T) - 2, Length(S));",
    "AD3": "D := Copy(S, I + 2, 3);",
    "AD4": "D := Copy(S, 1, Length(S) - 1);",
    "AD5": "D := Copy(S, 1, Length(S) - 2);",
    "AD6": "D := Copy(S, I + 3, 3);",
}

TEMPLATE = """program %s;
var S, T, D: string;
    I, J: Word;
begin
  S := 'abcdefghij'; T := 'xyz';
  I := 4; J := 2;
%s
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        print(name)
        for i in disassemble(seg[frame:frame + 120], frame, set()):
            if i.mnemonic in ("mov", "xor", "inc", "dec", "add",
                              "sub", "push"):
                print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("COPYADJ-PROBE-OK" if good else "COPYADJ-PROBE-FAILED")
