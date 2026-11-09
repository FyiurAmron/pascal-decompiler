"""Discarded Random(limit) statement lowering (TP 7.01).

Context: TPD0D57 carries four `mov ax, 15 ; push ax ;
call random_limit` sites whose results park in a register
for a following byte/word transform (the transform
itself is NOP-patched in the binary and stays BASM). The
call alone could still spell Pascal if a discarded
function result compiles to exactly push+call.
Cases:
  D1 `Random(15);` as a statement (default directives)
  D2 `{$X+} Random(15);`
  D3 `Random(W);` with a variable limit
  D4 `W := Random(15);` control (same head, then a store)
Measured: the discarded form does NOT compile under
default directives or `{$X+}` (Random is an intrinsic,
not an extended-syntax function), with constant or
variable limits. The call sites therefore cannot split
at the call; they stay BASM with their register park.
PASS: D1/D2/D3 all fail to compile and the D4 control
compiles.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/randdiscard_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox

PROG = """program %s;
var W: Word;
%sprocedure P;
begin
  %s
  W := 7;
end;
begin
  P;
end.
"""

CASES = {
    "D1": PROG % ("D1", "", "Random(15);"),
    "D2": PROG % ("D2", "{$X+}\n", "Random(15);"),
    "D3": PROG % ("D3", "", "Random(W);"),
    "D4": PROG % ("D4", "", "W := Random(15);"),
}


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=240)
    good = True
    for name in ("D1", "D2", "D3"):
        failed = name + ".EXE" not in out
        print(name, "discarded Random rejected:",
              "PASS" if failed else "FAIL")
        good = good and failed
    ok = "D4.EXE" in out
    print("D4 control compiles:", "PASS" if ok else "FAIL")
    good = good and ok
    sys.exit(0 if good else 1)
