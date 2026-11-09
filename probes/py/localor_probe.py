"""Frame-local repeat-until-or lowerings (TP 7.01).

Context: OTCHLAN's key loop closes `until (L1 = 't') or
(L1 = 'n')` over a Char local (probe RC7 in
probes/py/readchar_probe.py pins the two direct imm8
compares: je exit, then jne back). The local repeat-or
row generalizes over frame scalar kinds, so the numeric
twins need their own pins.
Cases:
  L1 Byte local, equality rungs
  L2 Word local, equality rungs (imm8 and imm16 forms)
  L3 Integer local, relational rungs
PASS: each case shows at least two compare rungs at one
frame depth; every rung but the last jumps forward to
the byte right after the chain, and the last jumps
backward to the loop top.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/localor_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz, main_segment

PROG = """program %s;
procedure P;
var %s
begin
  %s
end;
begin
  P;
end.
"""

CASES = {
    "L1": PROG % ("L1", "B: Byte;",
                  "B := 0;\n  repeat\n    B := B + 1;\n"
                  "  until (B = 1) or (B = 2);"),
    "L2": PROG % ("L2", "W: Word;",
                  "W := 0;\n  repeat\n    W := W + 1;\n"
                  "  until (W = 100) or (W = 200);"),
    "L3": PROG % ("L3", "I: Integer;",
                  "I := 0;\n  repeat\n    I := I + 1;\n"
                  "  until (I < 0) or (I > 10);"),
}


def procs(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    frame = seg.find(b"\x55\x89\xe5")
    end = seg.find(b"\x5d\xc3", frame) + 2
    return list(disassemble(seg[frame:end], frame, set()))


def check(name, body):
    rungs = []
    for i, ins in enumerate(body[:-1]):
        if ins.mnemonic == "cmp" and "[bp - " in ins.text \
                and body[i + 1].branch_target is not None:
            rungs.append((ins, body[i + 1]))
    # Keep the trailing run of consecutive cmp/jcc pairs.
    chain = []
    for pair in rungs:
        if chain and pair[0].addr != chain[-1][1].end:
            chain = []
        chain.append(pair)
    if len(chain) < 2:
        print(name, "FAIL: rungs", len(chain))
        return False
    end = chain[-1][1].end
    ok = all(j.branch_target == end for _, j in chain[:-1]) \
        and chain[-1][1].branch_target < chain[0][0].addr
    for cmp_ins, j in chain:
        print(f"  {name} {cmp_ins.text} ; {j.text}")
    print(name, "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=240)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            print(name, "COMPILE-FAIL")
            good = False
            continue
        good = check(name, procs(out[name + ".EXE"])) and good
    sys.exit(0 if good else 1)
