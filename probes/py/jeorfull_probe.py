import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PAD = "\n".join("  W := W + %d;" % (100 + i) for i in range(60))
CANDS = {
    "JEOR": """program JEOR;
var W: Word;
begin
  W := 1;
  if (W = 1) or (W = 2) then W := W + 12;
  W := W + 1;
end.
""",
    "JEOR3": """program JEOR3;
var W: Word;
begin
  W := 1;
  if (W = 1) or (W = 2) or (W = 3) then W := W + 12;
  W := W + 1;
end.
""",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        print("  %04X %-16s %s" % (i.addr, i.raw.hex(" "), i.text))
