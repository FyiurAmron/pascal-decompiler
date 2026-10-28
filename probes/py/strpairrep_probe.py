"""Two-variable string compare closing a repeat loop (far exit).

Hypothesis: `repeat B until A = B` with a far body exits
taken-to-exit (`je` to the exit plus a near `jmp` back to the
loop top), mirroring the far-then lowering (probe
strpairfar_probe.py SF2/SF4). U1 is the near control (`jne`
back to the top, no transfer); U2/U3 pin both polarities over
a ~200-byte body; U4 pins the scaled table arm over the same
body (the game 0D57:P148B shape: compare, `je` forward out,
near transfer back into the read loop). Compiled with 7.01
like probes/py/strpair_probe.py.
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
procedure P(I: Word); far;
var D: string;
begin
%s
end;
begin
  I := 3;
  P(I);
end.
"""

LOOP = """  repeat
%s
  until %s;"""

CASES = {
    # U1: near control
    "U1": HEAD % ("U1", LOOP % ("    H := H + 1;",
                                "A = B")),
    # U2: far `until A = B`
    "U2": HEAD % ("U2", LOOP % (pad(25),
                                "A = B")),
    # U3: far `until A <> B`
    "U3": HEAD % ("U3", LOOP % (pad(25),
                                "A <> B")),
    # U4: scaled table arm, far `until T[I].F = D`
    "U4": HEAD % ("U4", LOOP % (pad(25),
                                "T[I].F = D")),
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
            out.append((insn.addr, jcc.mnemonic, len(jcc.raw),
                        jcc.branch_target, jmp))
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
        print(name, shape_of(name, out[name + ".EXE"]))
    # Near control: bare short `jne` back to the top, no transfer.
    u1 = shape_of("U1", out["U1.EXE"])
    assert len(u1) == 1 and u1[0][1:3] == ("jne", 2) \
        and u1[0][4] is None and u1[0][3] < u1[0][0], u1
    # Far `until =`: taken-to-exit `je` plus a near transfer back.
    for name in ("U2", "U4"):
        shapes = shape_of(name, out[name + ".EXE"])
        assert len(shapes) == 1, (name, shapes)
        addr, jcc, ln, exit_tgt, jmp = shapes[0]
        assert (jcc, ln) == ("je", 2), (name, shapes)
        assert jmp is not None and jmp[0] == "jmp" \
            and jmp[1] == 3, (name, shapes)
        assert exit_tgt > addr and jmp[2] < addr, (name, shapes)
    # Far `until <>`: taken-to-exit `jne` plus a near transfer.
    u3 = shape_of("U3", out["U3.EXE"])
    assert len(u3) == 1 and u3[0][1] == "jne" \
        and u3[0][4] is not None and u3[0][4][0] == "jmp", u3
    print("STRPAIRREP-OK")


if __name__ == "__main__":
    main()
