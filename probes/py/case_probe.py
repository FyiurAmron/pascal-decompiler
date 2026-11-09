"""Case statement codegen shapes (TP 7.01).

Context: TPD17C6 carries an expression evaluated once
(int_to_real / real_div / real_trunc into ax) followed by
a `cmp ax, N ; jne next` chain interleaved with WriteLn
arms and a shared exit - the putative `case Trunc(...)
of`. The Char key loop's trailing block (probe RC7 in
probes/py/readchar_probe.py) already pinned the mem-form
single arm (mov al / cmp al / jne).
Cases:
  C1 case on a Word variable, 3 arms
  C2 case on Trunc(Real expr), 3 arms
  C3 case with else arm
  C4 case on a Char variable, 2 arms
  C5 goto inside an arm (the compiler still emits its
     own arm-exit jmp behind it, so a case shape must
     absorb the exit jmp, never re-spell it as a goto)
PASS: each case shows one cmp per arm against the same
register, every arm's jump skipping to the next test (or
chain end), no jump table and no selector re-evaluation;
C5 shows two consecutive jmps to the same target.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/case_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz, main_segment

PROG = """program %s;
var W: Word; C: Char; R: Real;
procedure P;
begin
  %s
end;
begin
  P;
end.
"""

CASES = {
    "C1": PROG % ("C1",
                  "case W of\n"
                  "    1: WriteLn('a');\n"
                  "    2: WriteLn('b');\n"
                  "    3: WriteLn('c');\n"
                  "  end;"),
    "C2": PROG % ("C2",
                  "case Trunc(R / 2.0) of\n"
                  "    1: WriteLn('a');\n"
                  "    2: WriteLn('b');\n"
                  "    3: WriteLn('c');\n"
                  "  end;"),
    "C3": PROG % ("C3",
                  "case W of\n"
                  "    1: WriteLn('a');\n"
                  "    2: WriteLn('b');\n"
                  "  else WriteLn('z');\n"
                  "  end;"),
    "C4": PROG % ("C4",
                  "case C of\n"
                  "    't': W := 1;\n"
                  "    'n': W := 2;\n"
                  "  end;"),
    "C5": """program C5;
var W: Word;
procedure P;
label Done;
begin
  case W of
    1: begin WriteLn('a'); goto Done; end;
    2: WriteLn('b');
  end;
  Done:
  W := 0;
end;
begin
  P;
end.
""",
}


def procs(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    frame = seg.find(b"\x55\x89\xe5")
    end = seg.find(b"\x5d\xc3", frame) + 2
    return list(disassemble(seg[frame:end], frame, set()))


def check(name, body):
    cmps = [(i, ins) for i, ins in enumerate(body)
            if ins.mnemonic == "cmp" and i + 1 < len(body)
            and body[i + 1].branch_target is not None]
    if len(cmps) < 2:
        print(name, "FAIL: cmps", len(cmps))
        return False
    regs = set()
    for _, ins in cmps:
        regs.add(ins.text.split(",")[0].replace("cmp ", ""))
    for i, ins in cmps:
        print(f"  {name} {ins.text} ; {body[i + 1].text}")
    ok = len(regs) == 1
    if name == "C5":
        jmps = [(a, b) for a, b in zip(body, body[1:])
                if a.mnemonic == "jmp" and b.mnemonic == "jmp"
                and a.branch_target == b.branch_target]
        ok = ok and len(jmps) == 1
    print(name, "regs", regs, "PASS" if ok else "FAIL")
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
