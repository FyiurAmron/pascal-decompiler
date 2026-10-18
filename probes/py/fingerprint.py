"""Behavioral fingerprint probes: LongInt shift matrix + Byte/ShortInt
range-overflow checks. Compiles once, dumps verified-code shapes."""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _verified_code

counts = [0, 1, 7, 8, 15, 16, 17, 23, 24, 31]
lines = ["program SHLMAT;", "var x: LongInt; c: Byte;", "begin"]
lines.append("  x := 1;")
for n in counts:
    lines.append(f"  Writeln(x shl {n});")
    lines.append(f"  Writeln(x shr {n});")
lines.append("  c := 17;")
lines.append("  Writeln(x shl c);")
lines.append("  Writeln(x shr c);")
lines.append("end.")
SHLMAT = "\n".join(lines) + "\n"

RNGCHK = """program RNGCHK;
{$R+}{$Q+}
var B: Byte; S: ShortInt; I: Integer; W: Word;
begin
  I := 127; B := I;
  I := 128; B := I;
  I := 255; B := I;
  I := -1; B := I;
  I := 127; S := I;
  I := 128; S := I;
  I := -128; S := I;
  I := -129; S := I;
  B := B + 1;
  S := S - 1;
  W := 65535; I := W;
end.
"""

out = dosbox.compile_all("7.0", {"SHLMAT": SHLMAT, "RNGCHK": RNGCHK}, timeout=600)
for name in ("SHLMAT", "RNGCHK"):
    exe = out.get(name + ".EXE")
    if exe is None:
        print(name, "FAILED:", out.get(name + ".LOG", b"")[-200:])
        continue
    mz = parse_mz(exe)
    art, split, sys_seg, _, relocs = analyse(exe)
    print(f"== {name} sys={sys_seg:#x} body={len(split.body)}")
    for i in _verified_code(split, relocs):
        print(f"   {i.addr:04x} {i.raw.hex():12s} {i.text}")
