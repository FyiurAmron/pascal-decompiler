"""Probe sources for unit-init file setup vs BOMBKI 1C0Fh init (000Dh).

INTA: unit with `Assign(F, 'xx'); Rewrite(F);` in its init section.
INTS: same under a late `{$S-}`. INTB: `Reset(F);` only.
INTS2: `{$S-}` at unit top: procedure AND init blocks lose StackCheck,
proving the frameless-check skeleton `55 89 E5 ... 5D CB` is stock
`{$S-}` output - matching BOMBKI 1C0Fh:000Dh's skeleton.

What stock TPC never emits (hence custom in BOMBKI): the filename-less
setup `push file; push cs; E8 <near>` into a `retf`-returning routine
(BOMBKI 0019h/002Ch -> 033Ch), and init file opens without Assign -
BOMBKI's 000Dh calls Reset(06A2h)/Rewrite(07A2h) directly after its
hand-rolled 033Ch prefill. Stock Assign always passes a name pointer
and uses 9A far calls.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/initfile_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

INTA = """unit INTA;
interface
procedure P; far;
implementation
var F: Text;
procedure P;
begin
end;
begin
  Assign(F, 'xx');
  Rewrite(F);
end.
"""

INTS2 = """unit INTS2;
{$S-}
interface
procedure P; far;
implementation
var F: Text;
procedure P;
begin
  Assign(F, 'xx');
end;
begin
  Reset(F);
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"INTA": INTA, "INTS2": INTS2})
    for name in ("INTA", "INTS2"):
        if name + ".TPU" not in out:
            print(name, "FAILED", out.get(name + ".LOG", b"").decode("latin1"))
            continue
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print(name, "block", len(block.code), block.code.hex(" "))
