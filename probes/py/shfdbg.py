import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp import detect
from tpdecomp.detect import stackcheck_offset, shift_helper_form
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse
src = ("program SHF70;\nvar L, R: LongInt;\nprocedure P(a: Integer);\nvar X, Y: Integer;\n"
       "begin\n  X := a + 1;\n  Y := X * 2;\n  if Y > 100 then X := Y;\nend;\n"
       "begin\n  L := $12345678;\n  R := L shl 17;\n  R := L shr 17;\n  P(5);\nend.\n")
out = dosbox.compile_all("7.0", {"SHF70": src})
exe = out.get("SHF70.EXE")
print("compiled:", exe is not None, len(exe) if exe else 0)
print("stackcheck:", stackcheck_offset(exe))
print("shift form:", shift_helper_form(exe))
mz = parse_mz(exe)
print("ranges:", [(f"{a:04X}", f"{b:04X}") for a, b in mz.relocation_segment_ranges()])
art, split, sys_seg, _, _ = analyse(exe)
print("sys_seg:", hex(sys_seg) if sys_seg is not None else None)
