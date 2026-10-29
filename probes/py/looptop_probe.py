"""Loop-top Copy chain codegen (TP 7.01).

Context: OTCHLAN PREFIX_1F repeats `L512 := Copy(A0, Length(A0), 1)`
as its first body statement - the `until` back edge lands on the
chain definer's first byte. Hypothesis (vision_chainlooptop.md):
TPC keeps the definer plus the assignback adjacent at loop top
and re-enters at the start.
Cases (A0: value string param; L512: string local):
  R1  repeat chain-first, Length index (the 1F shape)
  R2  repeat chain-first, constant index (control)
  R3  repeat chain-second (back edge lands before the chain)
  R4  while chain-first (loop-top test geometry)
For each build prints every loop edge plus the raw bytes from
each Copy-fn definer through its assignback.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/looptop_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TEMPLATE = """program %s;
%s
begin
  %s
end.
"""

PREFIX = "var S, T: string;\n"

CASES = {
    "R1": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R2": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, 1, 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R3": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  repeat
    A0 := A0 + '.';
    L512 := Copy(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
end;""",
    "R4": """procedure P(A0: string; var A1: string);
var L512: string;
begin
  A0 := A1;
  while L512 <> ' ' do begin
    L512 := Copy(A0, Length(A0), 1);
  end;
  A1 := A0;
end;""",
}

MAIN = "  S := 'abcdef'; P(S, T);"


def show(name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = disassemble(seg, 0, set())
    for ins in body:
        if ins.branch_target is not None and ins.addr >= 0x20:
            print(name, "edge", hex(ins.addr), "->",
                  hex(ins.branch_target), ins.mnemonic)
    print(name, "------")


if __name__ == "__main__":
    srcs = {name: TEMPLATE % (name, PREFIX + proc, MAIN)
            for name, proc in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        show(name, out[name + ".EXE"])
    sys.exit(0 if good else 1)
