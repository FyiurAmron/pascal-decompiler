"""Two-variable string compare with far body (game 17C6:P1570 shape).

Hypothesis: `if A = B then <far body>` lowers taken-to-body
(`je body` plus a near `jmp` to the join), so a row reading
the jump polarity (`je` spells `<>`) inverts the source. SF1
is the near control (`jne` to the join). SF2/SF3 pin both
polarities over a ~200-byte body; SF4 pins the scaled table
arm over the same body (the game 17C6:P1570 shape:
`mov ax, K ; mul ; mov di, ax ; add di, BASE` plus the
compare). SF5/SF6 bracket the near/far switch (~100/~140
bytes) to check the literal rows' 122 gate carries over.
Compiled with 7.01 like probes/py/strpair_probe.py.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz


def pad(n, var="H"):
    return "\n".join(f"  {var} := {var} + {100 + i};" for i in range(n))


HEAD = """program %s;
type R = record
  A: Word;
  F: string[8];
end;
var T: array[1..10] of R;
var I: Word;
var A, B: string;
var H: Word;
procedure F(I: Word); far;
var D: string;
begin
%s
end;
begin
  I := 3;
  F(I);
end.
"""

CASES = {
    # SF1: near control, plain locals
    "SF1": HEAD % ("SF1", "  if A = B then H := 1;"),
    # SF2: far `=` over ~200-byte body
    "SF2": HEAD % ("SF2", "  if A = B then begin\n%s\n  end;" % pad(25)),
    # SF3: far `<>` over ~200-byte body
    "SF3": HEAD % ("SF3", "  if A <> B then begin\n%s\n  end;" % pad(25)),
    # SF4: scaled table arm, far `=` (game shape)
    "SF4": HEAD % ("SF4",
                   "  if T[I].F = D then begin\n%s\n  end;" % pad(25)),
    # SF5/SF6: threshold bracket for `=`
    "SF5": HEAD % ("SF5", "  if A = B then begin\n%s\n  end;" % pad(12)),
    "SF6": HEAD % ("SF6", "  if A = B then begin\n%s\n  end;" % pad(17)),
}


def shape_of(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
    seg = max({i.far_call[0] for i in ins if i.far_call is not None})
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(bytes(mz.image[seg * 16:bounds[seg] * 16]))
    eq = next(off for off, h in helpers.items() if h.name == "str_eq")
    out = []
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall" and insn.far_call is not None \
                and insn.far_call[1] == eq:
            jcc = ins[n + 1]
            nxt = ins[n + 2] if n + 2 < len(ins) else None
            jmp = (nxt.mnemonic, len(nxt.raw), nxt.branch_target) \
                if nxt is not None and nxt.mnemonic == "jmp" else None
            out.append((jcc.mnemonic, len(jcc.raw), jcc.branch_target,
                        jmp))
    return out


def main():
    out = dosbox.compile_all("7.01", CASES, timeout=600)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print("COMPILE-FAIL", name,
                  [line.strip() for line in log.splitlines()
                   if "Error" in line][:2])
            raise SystemExit(1)
    for name in CASES:
        shapes = shape_of(name, out[name + ".EXE"])
        print(name, shapes)
    # Near control: bare short `jne` to the join, no transfer.
    s1 = shape_of("SF1", out["SF1.EXE"])
    assert len(s1) == 1 and s1[0][:3] == ("jne", 2, s1[0][2]) \
        and s1[0][3] is None, s1
    # Far `=`: taken-to-body `je` plus a near transfer to the join.
    for name in ("SF2", "SF4"):
        shapes = shape_of(name, out[name + ".EXE"])
        assert len(shapes) == 1, (name, shapes)
        jcc, ln, body, jmp = shapes[0]
        assert (jcc, ln) == ("je", 2), (name, shapes)
        assert jmp is not None and jmp[0] == "jmp" \
            and len(out[name + ".EXE"]) > 0 and jmp[1] == 3, \
            (name, shapes)
        assert jmp[2] != body, (name, shapes)
    # Far `<>`: taken-to-body `jne` plus a near transfer.
    s3 = shape_of("SF3", out["SF3.EXE"])
    assert len(s3) == 1 and s3[0][0] == "jne" \
        and s3[0][3] is not None and s3[0][3][0] == "jmp", s3
    print("STRPAIRFAR-OK")


if __name__ == "__main__":
    main()
