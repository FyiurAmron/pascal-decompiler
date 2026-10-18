"""Probe: where does TPC place program vars relative to the System unit data?

Compiles a small program with known string vars, then reads back the ds:
offsets that the generated code loads into di (mov di, <imm16>) for the
string assignments.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

PROBE = """program P1;
var
  a: string;
  b: string;
  c: string;
begin
  a := 'AAAAAAAAAAAAAAAA';
  b := 'BBBBBBBBBBBBBBBB';
  c := 'CCCCCCCCCCCCCCCC';
end.
"""

res = compile_all("7.0", {"P1": PROBE})
if "P1.EXE" not in res:
    for k, v in res.items():
        print(k, v[:400])
    sys.exit(1)

data = res["P1.EXE"]
mz = parse_mz(data)
lo, hi = main_segment(mz)
insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())

pat = re.compile(r"mov di, (0x[0-9a-f]+)")
imm = []
for i in insns:
    m = pat.search(i.text)
    if m:
        imm.append(int(m.group(1), 16))
print("mov di, <imm16> values:")
for a in sorted(set(imm)):
    print("  ds:%04X" % a)

# direct memory refs too
brack = re.compile(r"\[([^\]]*)\]")
hexval = re.compile(r"0x[0-9a-f]+")
hits = sorted({int(h, 16)
               for i in insns for m in brack.finditer(i.text)
               for h in hexval.findall(m.group(1))
               if not re.search(r"(ss|cs|es):", i.text)})
print("direct refs:", ["%04X" % h for h in hits])
